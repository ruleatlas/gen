package fetch

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestFetchSmallResponseIsSuccess(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("figma.com\n")) // 10 bytes
	}))
	defer srv.Close()

	f := New(Options{CacheDir: t.TempDir(), TTL: time.Hour})
	res := f.Fetch(context.Background(), srv.URL)
	if !res.OK() {
		t.Fatalf("10-byte response rejected: %+v", res)
	}
	if string(res.Content) != "figma.com\n" {
		t.Fatalf("content = %q", res.Content)
	}
}

func TestFetchEmptyResponseFails(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	f := New(Options{CacheDir: t.TempDir()})
	res := f.Fetch(context.Background(), srv.URL)
	if res.OK() {
		t.Fatalf("empty response accepted: %+v", res)
	}
	if res.Err == nil {
		t.Fatal("expected error for empty response")
	}
}

func TestFetchCacheAndStaleFallback(t *testing.T) {
	var requests atomic.Int32
	var fail atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if fail.Load() {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		w.Write([]byte("DOMAIN,example.com\n"))
	}))
	defer srv.Close()

	cache := t.TempDir()
	f := New(Options{CacheDir: cache, TTL: time.Hour, Retries: 1})
	first := f.Fetch(context.Background(), srv.URL)
	if !first.OK() || first.Cached {
		t.Fatalf("first fetch = %+v", first)
	}
	second := f.Fetch(context.Background(), srv.URL)
	if !second.OK() || !second.Cached {
		t.Fatalf("expected cached result, got %+v", second)
	}
	if requests.Load() != 1 {
		t.Fatalf("cache miss, requests = %d", requests.Load())
	}

	fail.Store(true)
	fresh := New(Options{CacheDir: cache, TTL: 0, Retries: 1})
	stale := fresh.Fetch(context.Background(), srv.URL)
	if !stale.OK() || !stale.Stale {
		t.Fatalf("expected stale fallback, got %+v", stale)
	}
	if string(stale.Content) != "DOMAIN,example.com\n" {
		t.Fatalf("stale content = %q", stale.Content)
	}
}

func TestFetchRetries(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) < 3 {
			http.Error(w, "retry", http.StatusInternalServerError)
			return
		}
		w.Write([]byte("ok\n"))
	}))
	defer srv.Close()

	f := New(Options{CacheDir: t.TempDir(), Retries: 2, Timeout: 5 * time.Second})
	res := f.Fetch(context.Background(), srv.URL)
	if !res.OK() {
		t.Fatalf("retries did not recover: %+v", res)
	}
	if calls.Load() != 3 {
		t.Fatalf("calls = %d, want 3", calls.Load())
	}
}

func TestFetchAllConcurrent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("x\n"))
	}))
	defer srv.Close()

	urls := make([]string, 100)
	for i := range urls {
		urls[i] = srv.URL
	}
	f := New(Options{CacheDir: t.TempDir(), Workers: 16})
	results := f.FetchAll(context.Background(), urls)
	if len(results) != 1 {
		t.Fatalf("duplicate URLs must collapse, got %d results", len(results))
	}
	for _, res := range results {
		if !res.OK() {
			t.Fatalf("result = %+v", res)
		}
	}
}
