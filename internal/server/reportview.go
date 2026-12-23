package server

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/suite"
)

// severity orders the outcomes in the pages: first what needs attention.
var severity = []suite.Outcome{
	suite.NotMet, suite.Departs, suite.NotJudged, suite.Permissive, suite.Met, suite.Recorded, suite.NotApplicable, suite.Manual,
}

var meanings = map[suite.Outcome]string{
	suite.NotMet:        "Breach of a MUST or MUST NOT.",
	suite.Departs:       "Failure in a SHOULD or SHOULD NOT.",
	suite.NotJudged:     "No verdict yet. It is never a pass.",
	suite.Permissive:    "General MFA was asserted with the second factor skipped on a remembered device, which is debatable.",
	suite.Met:           "No breach was found. If the requirement is only partly observable, that is all it says.",
	suite.Recorded:      "For information.",
	suite.NotApplicable: "The declarations rule it out.",
	suite.Manual:        "An SP cannot see these, so they are neither a pass nor a failure. Check them by other means.",
}

type reportView struct {
	*suite.Report
	Headline  headline
	Groups    []group // without the manual entries, first what needs attention
	Manual    group
	Scenarios []scenarioResult
	Stale     []string // scenarios whose attempt no longer counts
	Version   string   // empty in a file, which follows no run
	Policy    string
}

// headline sums up the run. Tone is the outcome that gives it colour and icon.
type headline struct {
	Tone    suite.Outcome
	Title   string
	Details []string
}

type group struct {
	Outcome suite.Outcome
	Meaning string
	Entries []entryView
}

type entryView struct {
	suite.EntryReport
	Index int // in the profile
	Open  bool
}

type tally struct {
	Outcome suite.Outcome
	N       int
}

type scenarioResult struct {
	suite.ScenarioReport
	Outcomes []tally
}

func newReportView(r *suite.Report) *reportView {
	v := &reportView{Report: r, Headline: newHeadline(r), Policy: inMeta(savedCSP)}
	for _, o := range severity {
		g := group{Outcome: o, Meaning: meanings[o]}
		for i, e := range r.Entries {
			if e.Outcome != o {
				continue
			}
			e.Verdicts = worstFirst(e.Verdicts)
			g.Entries = append(g.Entries, entryView{EntryReport: e, Index: i, Open: o == suite.NotMet || o == suite.Departs})
		}
		switch {
		case o == suite.Manual:
			v.Manual = g
		case len(g.Entries) > 0:
			v.Groups = append(v.Groups, g)
		}
	}
	for _, s := range r.Scenarios {
		v.Scenarios = append(v.Scenarios, newScenarioResult(s))
		if s.Stale {
			v.Stale = append(v.Stale, s.ID)
		}
	}
	return v
}

func newScenarioResult(s suite.ScenarioReport) scenarioResult {
	s.Verdicts = worstFirst(s.Verdicts)
	return scenarioResult{s, tallies(s)}
}

// worstFirst sorts a copy: the report itself does not change.
func worstFirst(vs []suite.Verdict) []suite.Verdict {
	rank := func(v suite.Verdict) int { return slices.Index(severity, v.Outcome) }
	return slices.SortedStableFunc(slices.Values(vs), func(a, b suite.Verdict) int { return cmp.Compare(rank(a), rank(b)) })
}

func tallies(s suite.ScenarioReport) (out []tally) {
	n := map[suite.Outcome]int{suite.NotJudged: len(s.NotJudged)}
	for _, v := range s.Verdicts {
		n[v.Outcome]++
	}
	for _, o := range severity {
		if n[o] > 0 {
			out = append(out, tally{o, n[o]})
		}
	}
	return out
}

// Bar has the groups that are a result: not what is not applicable.
func (v *reportView) Bar() (out []group) {
	for _, g := range v.Groups {
		if g.Outcome != suite.NotApplicable {
			out = append(out, g)
		}
	}
	return out
}

// Counts has every group, the manual one last.
func (v *reportView) Counts() []group {
	if len(v.Manual.Entries) == 0 {
		return v.Groups
	}
	return append(slices.Clip(v.Groups), v.Manual)
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func newHeadline(r *suite.Report) headline {
	count := map[suite.Outcome]int{}
	unsigned := 0
	for _, e := range r.Entries {
		count[e.Outcome]++
		if slices.ContainsFunc(e.Verdicts, func(v suite.Verdict) bool { return v.Unsigned }) {
			unsigned++
		}
	}
	total := len(r.Entries) - count[suite.Manual] - count[suite.NotApplicable]
	pending := count[suite.NotJudged]
	is := "are"
	if pending == 1 {
		is = "is"
	}
	left := fmt.Sprintf("%d of %s %s not judged", pending, plural(total, "requirement", "requirements"), is)

	var h headline
	switch {
	case count[suite.NotMet] > 0:
		h.Tone, h.Title = suite.NotMet, plural(count[suite.NotMet], "requirement is not met", "requirements are not met")
	case count[suite.Departs] > 0:
		h.Tone, h.Title = suite.Departs, plural(count[suite.Departs], "recommendation is not followed", "recommendations are not followed")
		h.Details = append(h.Details, "No breach of a requirement was found in what was judged.")
	case pending == total:
		h.Tone, h.Title = suite.NotJudged, "Nothing is judged"
	case pending > 0:
		h.Tone, h.Title = suite.NotJudged, "Incomplete: "+left
		h.Details = append(h.Details, "No breach found in what was judged.")
	case len(r.Warnings) > 0:
		h.Tone, h.Title = suite.Departs, "No breach found, but the declarations do not match the answers"
	case count[suite.Permissive] > 0:
		h.Tone, h.Title = suite.Permissive, "No breach found, under the permissive reading of A-1"
	default:
		h.Tone, h.Title = suite.Met, "No breach found in what was judged"
	}
	if n := count[suite.Departs]; n > 0 && h.Tone == suite.NotMet {
		h.Details = append(h.Details, plural(n, "recommendation is not followed.", "recommendations are not followed."))
	}
	if pending > 0 && h.Tone != suite.NotJudged {
		h.Details = append(h.Details, left+".")
	}
	if n := count[suite.Permissive]; n > 0 {
		h.Details = append(h.Details, plural(n, "requirement conforms", "requirements conform")+" only under the permissive reading of A-1.")
	}
	if unsigned > 0 {
		h.Details = append(h.Details, plural(unsigned, "result rests on an unsigned message: nothing proves that the IdP sent it.", "results rest on unsigned messages: nothing proves that the IdP sent them."))
	}
	if n := count[suite.Manual]; n > 0 {
		h.Details = append(h.Details, plural(n, "manual check is", "manual checks are")+" left to you.")
	}
	return h
}

// moment is a step of an exchange. Offset is from the request, to the second, as that is all an IdP may give.
type moment struct {
	Label  string
	Text   string // the time as the IdP wrote it
	Time   time.Time
	Offset string
}

func timeline(x *suite.Exchange) []moment {
	start := x.Sent.Truncate(time.Second)
	at := func(label, text string, t time.Time) moment {
		t = t.UTC().Truncate(time.Second)
		return moment{Label: label, Text: text, Time: t, Offset: offset(t.Sub(start))}
	}
	out := []moment{at("Request sent", "", x.Sent)}
	if x.Response == nil {
		return out
	}
	var unreadable []moment
	for _, s := range x.Response.Statements {
		m := moment{Label: "AuthnInstant", Text: s.AuthnInstant, Offset: "unreadable"}
		switch {
		case s.Instant != nil:
			m = at("AuthnInstant", s.AuthnInstant, *s.Instant)
		case s.AuthnInstant == "":
			m.Offset = "absent"
		}
		switch {
		case slices.Contains(out, m) || slices.Contains(unreadable, m):
		case s.Instant == nil:
			unreadable = append(unreadable, m)
		default:
			out = append(out, m)
		}
	}
	out = append(out, at("Response received", "", x.Received))
	slices.SortStableFunc(out, func(a, b moment) int { return a.Time.Compare(b.Time) })
	return append(out, unreadable...)
}

func offset(d time.Duration) string {
	switch {
	case d > 0:
		return "+" + d.String()
	case d < 0:
		return "−" + (-d).String()
	}
	return "0s"
}

type xmlView struct{ Name, Key, XML string }

func newXMLView(name, scenario string, exchange int, xml string) xmlView {
	return xmlView{Name: name, Key: fmt.Sprintf("%s/%d/%s", scenario, exchange+1, name), XML: xml}
}

func list(fs []suite.Factor) string {
	var out []string
	for _, f := range fs {
		out = append(out, string(f))
	}
	return strings.Join(out, ", ")
}
