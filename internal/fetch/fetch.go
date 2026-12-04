// Package fetch downloads rule sources with content-addressed caching, retries,
// and stale-cache fallback.
package fetch

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Options configures a Fetcher.
type Options struct {
	CacheDir  string
	TTL       time.Duration
	Workers   int
	Retries   int
	Timeout   time.Duration
	UserAgent string
	Client    *http.Client
}

// Result is the outcome for one URL.
type Result struct {
	URL       string
	Content   []byte
	Status    int
	Cached    bool
	Stale     bool
	FetchedAt time.Time
	Err       error
}

// OK reports whether usable content was obtained.
func (r Result) OK() bool { return r.Err == nil && len(r.Content) > 0 }

// Fetcher downloads sources. It is safe for concurrent use.
type Fetcher struct {
	opts   Options
	client *http.Client
}

// New creates a Fetcher with defaults applied.
func New(opts Options) *Fetcher {
	if opts.Workers <= 0 {
		opts.Workers = 16
	}
	if opts.Retries <= 0 {
		opts.Retries = 2
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 30 * time.Second
	}
	if opts.UserAgent == "" {
		opts.UserAgent = "ruleatlas-gen/1.0"
	}
	client := opts.Client
	if client == nil {
		client = &http.Client{Timeout: opts.Timeout}
	}
	return &Fetcher{opts: opts, client: client}
}

type cacheEntry struct {
	URL       string    `json:"url"`
	FetchedAt time.Time `json:"fetched_at"`
	SHA256    string    `json:"sha256"`
	Content   []byte    `json:"content"`
}

// Fetch returns content for url, consulting the cache first.
func (f *Fetcher) Fetch(ctx context.Context, url string) Result {
	now := time.Now()
	entry, hasCache := f.readCache(url)
	if hasCache && f.opts.TTL > 0 && now.Sub(entry.FetchedAt) < f.opts.TTL {
		return Result{
			URL:       url,
			Content:   entry.Content,
			Cached:    true,
			FetchedAt: entry.FetchedAt,
		}
	}

	content, status, err := f.download(ctx, url)
	if err == nil && len(content) < 1 {
		err = errors.New("empty response")
	}
	if err == nil {
		f.writeCache(cacheEntry{
			URL:       url,
			FetchedAt: now,
			SHA256:    hashBytes(content),
			Content:   content,
		})
		return Result{URL: url, Content: content, Status: status, FetchedAt: now}
	}

	res := Result{URL: url, Status: status, Err: err}
	if hasCache {
		res.Content = entry.Content
		res.FetchedAt = entry.FetchedAt
		res.Cached = true
		res.Stale = true
		res.Err = nil
	}
	return res
}

// FetchAll downloads urls concurrently and returns results keyed by URL.
func (f *Fetcher) FetchAll(ctx context.Context, urls []string) map[string]Result {
	unique := make([]string, 0, len(urls))
	seen := make(map[string]struct{}, len(urls))
	for _, url := range urls {
		if _, ok := seen[url]; ok {
			continue
		}
		seen[url] = struct{}{}
		unique = append(unique, url)
	}

	out := make(map[string]Result, len(unique))
	var mu sync.Mutex
	var wg sync.WaitGroup
	jobs := make(chan string)

	workers := f.opts.Workers
	if workers > len(unique) {
		workers = len(unique)
	}
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for url := range jobs {
				res := f.Fetch(ctx, url)
				mu.Lock()
				out[url] = res
				mu.Unlock()
			}
		}()
	}
	for _, url := range unique {
		select {
		case jobs <- url:
		case <-ctx.Done():
			close(jobs)
			wg.Wait()
			mu.Lock()
			for _, pending := range unique {
				if _, done := out[pending]; !done {
					out[pending] = Result{URL: pending, Err: ctx.Err()}
				}
			}
			mu.Unlock()
			return out
		}
	}
	close(jobs)
	wg.Wait()
	return out
}

func (f *Fetcher) download(ctx context.Context, url string) ([]byte, int, error) {
	var lastErr error
	var lastStatus int
	attempts := f.opts.Retries + 1
	for attempt := 0; attempt < attempts; attempt++ {
		if attempt > 0 {
			wait := time.Duration(1<<uint(attempt-1)) * 500 * time.Millisecond
			select {
			case <-time.After(wait):
			case <-ctx.Done():
				return nil, lastStatus, ctx.Err()
			}
		}
		reqCtx, cancel := context.WithTimeout(ctx, f.opts.Timeout)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, url, nil)
		if err != nil {
			cancel()
			return nil, 0, err
		}
		req.Header.Set("User-Agent", f.opts.UserAgent)
		resp, err := f.client.Do(req)
		if err != nil {
			cancel()
			lastErr = err
			if ctx.Err() != nil {
				return nil, lastStatus, ctx.Err()
			}
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
		resp.Body.Close()
		cancel()
		lastStatus = resp.StatusCode
		if readErr != nil {
			lastErr = readErr
			continue
		}
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("http %d", resp.StatusCode)
			if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
				continue
			}
			return nil, resp.StatusCode, lastErr
		}
		return body, resp.StatusCode, nil
	}
	if lastErr == nil {
		lastErr = errors.New("download failed")
	}
	return nil, lastStatus, lastErr
}

func (f *Fetcher) cachePath(url string) string {
	sum := sha256.Sum256([]byte(url))
	return filepath.Join(f.opts.CacheDir, hex.EncodeToString(sum[:])[:24]+".json")
}

func (f *Fetcher) readCache(url string) (cacheEntry, bool) {
	if f.opts.CacheDir == "" {
		return cacheEntry{}, false
	}
	data, err := os.ReadFile(f.cachePath(url))
	if err != nil {
		return cacheEntry{}, false
	}
	var entry cacheEntry
	if err := json.Unmarshal(data, &entry); err != nil {
		return cacheEntry{}, false
	}
	if entry.URL != url || len(entry.Content) == 0 {
		return cacheEntry{}, false
	}
	if entry.SHA256 != "" && entry.SHA256 != hashBytes(entry.Content) {
		return cacheEntry{}, false
	}
	return entry, true
}

func (f *Fetcher) writeCache(entry cacheEntry) {
	if f.opts.CacheDir == "" {
		return
	}
	if err := os.MkdirAll(f.opts.CacheDir, 0o755); err != nil {
		return
	}
	data, err := json.Marshal(entry)
	if err != nil {
		return
	}
	path := f.cachePath(entry.URL)
	tmp, err := os.CreateTemp(f.opts.CacheDir, ".cache-*")
	if err != nil {
		return
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return
	}
	_ = os.Rename(tmpName, path)
}

func hashBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
