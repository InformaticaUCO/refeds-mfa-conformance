package server

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/suite"
)

// reportOf makes a report with one entry per outcome.
func reportOf(outcomes ...suite.Outcome) *suite.Report {
	r := &suite.Report{Summary: map[suite.Outcome]int{}}
	for i, o := range outcomes {
		r.Entries = append(r.Entries, suite.EntryReport{ID: "R-" + string(rune('a'+i)), Level: suite.Must, Outcome: o})
		r.Summary[o]++
	}
	r.HasNotMet = r.Summary[suite.NotMet] > 0
	return r
}

func TestHeadline(t *testing.T) {
	for _, c := range []struct {
		name     string
		outcomes []suite.Outcome
		warnings []string
		tone     suite.Outcome
		title    string
		detail   string
	}{
		{"all met", []suite.Outcome{suite.Met, suite.Met}, nil, suite.Met, "No breach found in what was judged", ""},
		{"manual and not applicable count for nothing", []suite.Outcome{suite.Met, suite.Manual, suite.NotApplicable}, nil, suite.Met, "No breach found in what was judged", "1 manual check"},
		{"one breach", []suite.Outcome{suite.Met, suite.NotMet}, nil, suite.NotMet, "1 requirement is not met", ""},
		{"breaches come first", []suite.Outcome{suite.NotMet, suite.NotMet, suite.Departs, suite.NotJudged}, nil, suite.NotMet, "2 requirements are not met", "1 of 4 requirements is not judged"},
		{"departure", []suite.Outcome{suite.Met, suite.Departs}, nil, suite.Departs, "1 recommendation is not followed", "No breach of a requirement"},
		{"half done", []suite.Outcome{suite.Met, suite.NotJudged, suite.NotJudged, suite.Manual}, nil, suite.NotJudged, "Incomplete: 2 of 3 requirements are not judged", "No breach found in what was judged"},
		{"not judged beats permissive", []suite.Outcome{suite.Permissive, suite.NotJudged}, nil, suite.NotJudged, "Incomplete: 1 of 2 requirements is not judged", "permissive reading of A-1"},
		{"permissive", []suite.Outcome{suite.Met, suite.Permissive}, nil, suite.Permissive, "No breach found, under the permissive reading of A-1", ""},
		{"wrong declarations", []suite.Outcome{suite.Met}, []string{"S-18: D-3 did not hold"}, suite.Departs, "No breach found, but the declarations do not match the answers", ""},
		{"empty", nil, nil, suite.NotJudged, "Nothing is judged", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := reportOf(c.outcomes...)
			r.Warnings = c.warnings
			h := newReportView(r).Headline
			if h.Tone != c.tone || h.Title != c.title || !strings.Contains(strings.Join(h.Details, "\n"), c.detail) {
				t.Errorf("%+v", h)
			}
		})
	}
}

func TestHeadlineIsHonest(t *testing.T) {
	all := []suite.Outcome{suite.Met, suite.NotMet, suite.Departs, suite.Permissive, suite.NotApplicable, suite.Manual, suite.Recorded, suite.NotJudged}
	for mix := range 1 << len(all) {
		var os []suite.Outcome
		for i, o := range all {
			if mix&(1<<i) != 0 {
				os = append(os, o)
			}
		}
		h := newReportView(reportOf(os...)).Headline
		bad := slices.ContainsFunc(os, func(o suite.Outcome) bool {
			return o == suite.NotMet || o == suite.Departs || o == suite.Permissive || o == suite.NotJudged
		})
		if h.Tone == suite.Met && bad {
			t.Errorf("%v is green", os)
		}
		text := strings.ToLower(h.Title + strings.Join(h.Details, " "))
		if strings.Contains(text, "certified") || strings.Contains(text, "passed") {
			t.Errorf("%v: %s", os, text)
		}
	}
}

func TestHeadlineCountsUnsigned(t *testing.T) {
	r := reportOf(suite.Met, suite.Met)
	r.Entries[0].Verdicts = []suite.Verdict{{Outcome: suite.Met, Unsigned: true}}
	if h := newReportView(r).Headline; !strings.Contains(strings.Join(h.Details, "\n"), "1 result rests on an unsigned message") {
		t.Errorf("%+v", h)
	}
}

func TestGroups(t *testing.T) {
	r := reportOf(suite.Met, suite.Manual, suite.NotJudged, suite.NotMet, suite.Met, suite.Departs, suite.NotApplicable, suite.Recorded, suite.Permissive, suite.NotMet)
	v := newReportView(r)
	var got []string
	for _, g := range v.Groups {
		s := string(g.Outcome) + ":"
		for _, e := range g.Entries {
			s += " " + e.ID
			if open := g.Outcome == suite.NotMet || g.Outcome == suite.Departs; e.Open != open {
				t.Errorf("%s open: %v", e.ID, e.Open)
			}
		}
		if g.Meaning == "" {
			t.Errorf("%s is not explained", g.Outcome)
		}
		got = append(got, s)
	}
	want := []string{"not met: R-d R-j", "departs from a recommendation: R-f", "not judged: R-c", "conforms under the permissive reading of A-1: R-i", "met: R-a R-e", "recorded: R-h", "not applicable: R-g"}
	if !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
	if len(v.Manual.Entries) != 1 || v.Manual.Entries[0].ID != "R-b" {
		t.Errorf("manual: %+v", v.Manual)
	}
	if v.Groups[0].Entries[1].Index != 9 {
		t.Error("the order of the profile is lost")
	}
	bar := 0
	for _, g := range v.Bar() {
		bar += len(g.Entries)
	}
	if bar != 8 {
		t.Errorf("the bar has %d entries: manual and not applicable are no result", bar)
	}
	if n := len(v.Counts()); n != 8 {
		t.Errorf("%d counters", n)
	}
}

func TestVerdictsWorstFirst(t *testing.T) {
	r := reportOf(suite.NotMet)
	r.Entries[0].Verdicts = []suite.Verdict{{Scenario: "S-03", Outcome: suite.Met}, {Scenario: "S-05", Outcome: suite.NotJudged}, {Scenario: "S-09", Outcome: suite.NotMet}, {Scenario: "S-10", Outcome: suite.Met}}
	var got []string
	for _, v := range newReportView(r).Groups[0].Entries[0].Verdicts {
		got = append(got, v.Scenario)
	}
	if !slices.Equal(got, []string{"S-09", "S-05", "S-03", "S-10"}) {
		t.Error(got)
	}
	if r.Entries[0].Verdicts[0].Scenario != "S-03" {
		t.Error("the report itself was reordered")
	}
}

func TestScenarioOutcomes(t *testing.T) {
	r := reportOf()
	r.Scenarios = []suite.ScenarioReport{{ID: "S-03", Verdicts: []suite.Verdict{{Outcome: suite.Met}, {Outcome: suite.NotMet}, {Outcome: suite.Met}}, NotJudged: []string{"why"}}}
	got := newReportView(r).Scenarios[0].Outcomes
	if !slices.Equal(got, []tally{{suite.NotMet, 1}, {suite.NotJudged, 1}, {suite.Met, 2}}) {
		t.Errorf("%+v", got)
	}
}

func TestTimeline(t *testing.T) {
	sent := time.Date(2026, 1, 2, 10, 0, 0, 400e6, time.UTC)
	at := func(d time.Duration) *time.Time { i := sent.Truncate(time.Second).Add(d); return &i }
	st := func(raw string, i *time.Time) suite.Statement { return suite.Statement{AuthnInstant: raw, Instant: i} }
	for _, c := range []struct {
		name       string
		statements []suite.Statement
		want       []string
	}{
		{"new login", []suite.Statement{st("raw", at(5*time.Second))}, []string{"Request sent 0s", "AuthnInstant +5s", "Response received +8s"}},
		{"reused session", []suite.Statement{st("raw", at(-130*time.Second))}, []string{"AuthnInstant −2m10s", "Request sent 0s", "Response received +8s"}},
		{"same second", []suite.Statement{st("raw", at(0))}, []string{"Request sent 0s", "AuthnInstant 0s", "Response received +8s"}},
		{"repeated", []suite.Statement{st("raw", at(0)), st("raw", at(0))}, []string{"Request sent 0s", "AuthnInstant 0s", "Response received +8s"}},
		{"unreadable", []suite.Statement{st("yesterday", nil)}, []string{"Request sent 0s", "Response received +8s", "AuthnInstant unreadable"}},
		{"absent", []suite.Statement{st("", nil)}, []string{"Request sent 0s", "Response received +8s", "AuthnInstant absent"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			x := &suite.Exchange{Sent: sent, Received: sent.Add(8 * time.Second), Response: &suite.Observation{Statements: c.statements}}
			var got []string
			for _, m := range timeline(x) {
				got = append(got, m.Label+" "+m.Offset)
				if m.Label == "AuthnInstant" && m.Text != c.statements[0].AuthnInstant {
					t.Errorf("not as received: %q", m.Text)
				}
			}
			if !slices.Equal(got, c.want) {
				t.Errorf("%q", got)
			}
		})
	}
	if got := timeline(&suite.Exchange{Sent: sent}); len(got) != 1 {
		t.Errorf("without a response: %+v", got)
	}
}
