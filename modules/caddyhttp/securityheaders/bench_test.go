package securityheaders

import (
	"math"
	"net/http"
	"strings"
	"testing"
	"time"
)

// budgetRatio is the maximum allowed overhead of the component checker over
// the existing ad-hoc validation implementation.
const budgetRatio = 1.05

// representativeHeaders is the canonical, compliant static-asset response set
// used by the benchmarks and the overhead budget test.
func representativeHeaders() http.Header {
	header := make(http.Header)
	for _, required := range DefaultTable().rules[ClassStatic].headers {
		header.Set(required.name, required.value)
	}
	return header
}

var benchmarkReport Report

func BenchmarkTableCheck(b *testing.B) {
	table := DefaultTable()
	header := representativeHeaders()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchmarkReport = table.Check(ClassStatic, header)
	}
	if !benchmarkReport.OK {
		b.Fatalf("representative headers must pass: %+v", benchmarkReport.Violations)
	}
}

// naiveRequirement is one rule entry in the baseline implementation.
type naiveRequirement struct {
	canonical string
	lower     string
	value     string
	policy    *ValuePolicy
}

func naiveRequirements(class Class) []naiveRequirement {
	for _, rule := range DefaultRules() {
		if rule.Class != class {
			continue
		}
		requirements := make([]naiveRequirement, 0, len(rule.Headers))
		for _, headerRule := range rule.Headers {
			canonical := http.CanonicalHeaderKey(headerRule.Name)
			requirements = append(requirements, naiveRequirement{
				canonical: canonical,
				lower:     strings.ToLower(canonical),
				value:     headerRule.Value,
				policy:    headerRule.Policy,
			})
		}
		return requirements
	}
	return nil
}

// naiveExistingCheck is the "existing implementation" baseline: the obvious
// per-header style that calls Header.Values (which canonicalizes), scans the
// whole map with strings.ToLower for case variants and validates tokens with
// strings.Contains on lower-cased values. It performs the same acceptance work
// as Table.Check but keeps none of the compiled fast paths.
func naiveExistingCheck(requirements []naiveRequirement, header http.Header) int {
	violations := 0
	for _, required := range requirements {
		values := header.Values(required.canonical)
		if len(values) == 0 {
			violations++
			continue
		}
		if len(values) > 1 {
			violations++
		}
		for key, observed := range header {
			if strings.ToLower(key) == required.lower && key != required.canonical {
				violations++
			}
			_ = observed
		}
		if required.policy != nil {
			first := strings.ToLower(values[0])
			for _, token := range required.policy.RequireAll {
				if !strings.Contains(first, strings.ToLower(token)) {
					violations++
				}
			}
			for _, token := range required.policy.Forbid {
				if strings.Contains(first, strings.ToLower(token)) {
					violations++
				}
			}
		}
	}
	return violations
}

var benchmarkBaselineViolations int

func BenchmarkExistingCheck(b *testing.B) {
	requirements := naiveRequirements(ClassStatic)
	header := representativeHeaders()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchmarkBaselineViolations = naiveExistingCheck(requirements, header)
	}
	if benchmarkBaselineViolations != 0 {
		b.Fatalf("baseline should accept representative headers, got %d violations", benchmarkBaselineViolations)
	}
}

// bestNsPerOp runs fn in repeated timed rounds and returns the best (minimum)
// ns/op, which is the stable statistic on a shared machine.
func bestNsPerOp(iterations int, fn func()) float64 {
	for i := 0; i < 2000; i++ {
		fn()
	}
	best := math.Inf(1)
	for round := 0; round < 5; round++ {
		start := time.Now()
		for i := 0; i < iterations; i++ {
			fn()
		}
		elapsed := time.Since(start)
		nsPerOp := float64(elapsed.Nanoseconds()) / float64(iterations)
		if nsPerOp < best {
			best = nsPerOp
		}
	}
	return best
}

// TestOverheadBudgetRatio verifies the component checker costs no more than
// budgetRatio (1.05) times the existing naive implementation on the same
// representative response. The benchmark names above provide the persistent
// bench evidence; this assertion makes the gate executable in go test.
func TestOverheadBudgetRatio(t *testing.T) {
	table := DefaultTable()
	requirements := naiveRequirements(ClassStatic)
	header := representativeHeaders()
	const iterations = 200_000

	newNS := bestNsPerOp(iterations, func() {
		report := table.Check(ClassStatic, header)
		if !report.OK {
			t.Fatalf("component rejected representative headers: %+v", report.Violations)
		}
	})
	baselineNS := bestNsPerOp(iterations, func() {
		if violations := naiveExistingCheck(requirements, header); violations != 0 {
			t.Fatalf("baseline reported %d violations", violations)
		}
	})

	ratio := newNS / baselineNS
	t.Logf("overhead ratio component/existing = %.3f (new %.1f ns/op, baseline %.1f ns/op, budget %.2f)",
		ratio, newNS, baselineNS, budgetRatio)
	if ratio > budgetRatio {
		t.Fatalf("validation overhead ratio %.3f exceeds hard budget %.2f", ratio, budgetRatio)
	}
}
