package subsume

import (
	"fmt"
	"testing"
	"time"

	"github.com/ruleatlas/gen/internal/ir"
)

func rulesOf(values ...string) []ir.Rule {
	out := make([]ir.Rule, 0, len(values))
	for _, value := range values {
		out = append(out, ir.Rule{Type: ir.TypeDomainSuffix, Value: value})
	}
	return out
}

func TestApplySuffixConvergence(t *testing.T) {
	in := rulesOf("cn", "12306.cn", "360.cn", "abchina.com.cn", "example.com", "a.example.com")
	out, stats := Apply(in)
	if len(out) != 2 {
		t.Fatalf("out = %+v, want only cn and example.com", out)
	}
	if out[0].Value != "cn" || out[1].Value != "example.com" {
		t.Fatalf("out = %+v", out)
	}
	if stats.SuffixDropped != 4 {
		t.Fatalf("stats = %+v", stats)
	}
}

func TestApplyDomainRedundancy(t *testing.T) {
	in := []ir.Rule{
		{Type: ir.TypeDomain, Value: "example.com"},
		{Type: ir.TypeDomainSuffix, Value: "example.com"},
		{Type: ir.TypeDomain, Value: "api.example.com"},
		{Type: ir.TypeDomain, Value: "other.org"},
	}
	out, stats := Apply(in)
	if len(out) != 2 {
		t.Fatalf("out = %+v", out)
	}
	if out[0].Type != ir.TypeDomainSuffix || out[0].Value != "example.com" {
		t.Fatalf("suffix should win: %+v", out)
	}
	if out[1].Type != ir.TypeDomain || out[1].Value != "other.org" {
		t.Fatalf("unrelated domain lost: %+v", out)
	}
	if stats.DomainDropped != 2 {
		t.Fatalf("stats = %+v", stats)
	}
}

func TestApplyKeepsOtherTypes(t *testing.T) {
	in := []ir.Rule{
		{Type: ir.TypeIPCIDR, Value: "1.2.3.0/24"},
		{Type: ir.TypeDomainKeyword, Value: "google"},
		{Type: ir.TypeDomain, Value: "a.example.com"},
	}
	out, _ := Apply(in)
	if len(out) != 3 {
		t.Fatalf("out = %+v", out)
	}
}

func TestSetPreservesOrigins(t *testing.T) {
	set := ir.New("Test")
	set.Add(ir.Rule{Type: ir.TypeDomainSuffix, Value: "cn"}, ir.Origin{Source: "s", Line: 1})
	set.Add(ir.Rule{Type: ir.TypeDomainSuffix, Value: "a.cn"}, ir.Origin{Source: "s", Line: 2})
	out, _ := Set(set)
	if out.Len() != 1 {
		t.Fatalf("len = %d", out.Len())
	}
	if origins := out.Origins(out.Rules[0].Key()); len(origins) != 1 || origins[0].Line != 1 {
		t.Fatalf("origins = %+v", origins)
	}
}

func TestApplyLargePerformance(t *testing.T) {
	const n = 100000
	in := make([]ir.Rule, 0, n)
	for i := 0; i < n; i++ {
		in = append(in, ir.Rule{Type: ir.TypeDomainSuffix, Value: fmt.Sprintf("host%d.example%d.com", i, i%1000)})
	}
	in = append(in, ir.Rule{Type: ir.TypeDomainSuffix, Value: "com"})
	start := time.Now()
	out, stats := Apply(in)
	elapsed := time.Since(start)
	if len(out) != 1 {
		t.Fatalf("len = %d, stats = %+v", len(out), stats)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("subsume too slow: %v", elapsed)
	}
}

func BenchmarkApply100k(b *testing.B) {
	const n = 100000
	in := make([]ir.Rule, 0, n)
	for i := 0; i < n; i++ {
		in = append(in, ir.Rule{Type: ir.TypeDomainSuffix, Value: fmt.Sprintf("host%d.example%d.com", i, i%1000)})
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Apply(in)
	}
}
