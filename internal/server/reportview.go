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
	Headline     headline
	Findings     []finding
	Debatable    []string // scenarios that conform only under the reading A-1
	Tasks        []task
	Stuck        []entryView
	Groups       []group // without the manual entries, first what needs attention
	Manual       group
	Requirements []entryView // of the groups
	Scenarios    []scenarioWords
	States       []tally  // of the scenarios
	Stale        []string // scenarios whose attempt no longer counts
	Version      string   // empty in a file, which follows no run
	Policy       string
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
	requirementText
	Index int // in the profile
	Told  []told
}

// Section of the profile.
func (e entryView) Section() string {
	s, _, _ := strings.Cut(strings.TrimPrefix(e.ID, "R-"), "-")
	return s
}

// told is a verdict in plain words. Problem is the finding of a failure.
type told struct {
	suite.Verdict
	Scene   string // title of the scenario
	Says    string // of the requirement
	Text    string
	Problem *finding
}

// scenarioWords says what a scenario is for, what happened and how it ended.
type scenarioWords struct {
	scenarioResult
	Tests    string
	Do       string // the tester
	Tone     suite.Outcome
	Result   string
	Rows     []row
	Problems []scenarioProblem
	Told     []told // what is not a failure
	Why      []advice
}

// scenarioProblem is a finding with the requirements that it affects in one scenario.
type scenarioProblem struct {
	*finding
	Entries []string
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
	v := &reportView{Report: r, Findings: newFindings(r), Policy: inMeta(savedCSP)}
	tell := v.teller()
	view := func(i int, e suite.EntryReport) entryView {
		out := entryView{EntryReport: e, requirementText: requirementTexts[e.ID], Index: i}
		if out.Says == "" {
			out.Says = e.Text
		}
		for _, d := range worstFirst(e.Verdicts) {
			out.Told = append(out.Told, tell(d))
		}
		return out
	}
	for _, o := range severity {
		g := group{Outcome: o, Meaning: meanings[o]}
		for i, e := range r.Entries {
			if e.Outcome == o {
				g.Entries = append(g.Entries, view(i, e))
			}
		}
		switch {
		case o == suite.Manual:
			v.Manual = g
		case len(g.Entries) > 0:
			v.Groups = append(v.Groups, g)
			v.Requirements = append(v.Requirements, g.Entries...)
		}
	}
	tones := map[suite.Outcome]int{}
	for _, s := range r.Scenarios {
		w := newScenarioWords(r, s, tell)
		v.Scenarios = append(v.Scenarios, w)
		tones[w.Tone]++
		if s.Stale {
			v.Stale = append(v.Stale, s.ID)
		}
		if slices.ContainsFunc(s.Verdicts, func(d suite.Verdict) bool { return d.Outcome == suite.Permissive }) {
			v.Debatable = append(v.Debatable, s.ID)
		}
	}
	for _, o := range severity {
		if tones[o] > 0 {
			v.States = append(v.States, tally{o, tones[o]})
		}
	}
	var stuck []suite.EntryReport
	v.Tasks, stuck = newTasks(r)
	for _, e := range stuck {
		v.Stuck = append(v.Stuck, view(0, e))
	}
	for i := range v.Findings {
		f := &v.Findings[i]
		for _, e := range f.Entries {
			f.Told = append(f.Told, tell(suite.Verdict{Entry: e}))
		}
	}
	v.Headline = v.newHeadline()
	return v
}

// teller explains a verdict, with its finding if it is a failure.
func (v *reportView) teller() func(suite.Verdict) told {
	problem := map[suite.Verdict]*finding{}
	for i := range v.Findings {
		for _, d := range v.Findings[i].Verdicts {
			problem[d] = &v.Findings[i]
		}
	}
	titles, says := map[string]string{}, map[string]string{}
	for _, s := range v.Report.Scenarios {
		titles[s.ID] = s.Title
	}
	for _, e := range v.Entries {
		says[e.ID] = cmp.Or(requirementTexts[e.ID].Says, e.Text)
	}
	return func(d suite.Verdict) told {
		t := told{Verdict: d, Scene: titles[d.Scenario], Says: says[d.Entry], Problem: problem[d]}
		if d.Outcome == suite.NotJudged {
			t.Text = adviceFor(d.Reason).Why
		} else if t.Problem == nil {
			t.Text = explain(d)
		}
		return t
	}
}

func newScenarioWords(r *suite.Report, s suite.ScenarioReport, tell func(suite.Verdict) told) scenarioWords {
	w := scenarioWords{scenarioResult: newScenarioResult(s), Tests: scenarioTexts[s.ID]}
	if sc := suite.Find(s.ID); sc != nil {
		sc, _ = sc.For(r.Declarations)
		w.Do = sc.Browser
	}
	for _, d := range w.Verdicts {
		t := tell(d)
		if t.Problem == nil {
			w.Told = append(w.Told, t)
			continue
		}
		i := slices.IndexFunc(w.Problems, func(p scenarioProblem) bool { return p.finding == t.Problem })
		if i < 0 {
			i = len(w.Problems)
			w.Problems = append(w.Problems, scenarioProblem{finding: t.Problem})
		}
		if p := &w.Problems[i]; !slices.Contains(p.Entries, d.Entry) {
			p.Entries = append(p.Entries, d.Entry)
		}
	}
	for _, why := range s.NotJudged {
		a := adviceFor(why)
		if a.Action == declare {
			a, _ = due(s)
		}
		w.Why = append(w.Why, a)
	}
	for _, e := range session(s, 0) {
		if !e.x.Sent.IsZero() {
			w.Rows = append(w.Rows, newRow(e))
		}
	}
	w.Tone, w.Result = resultOf(s, w.Problems)
	return w
}

// resultOf sums up a scenario. What is still due shows, also next to a problem.
func resultOf(s suite.ScenarioReport, problems []scenarioProblem) (suite.Outcome, string) {
	has := func(o suite.Outcome) bool {
		return slices.ContainsFunc(s.Verdicts, func(d suite.Verdict) bool { return d.Outcome == o })
	}
	next, pending := due(s)
	left := map[action]string{finish: "not finished", doAgain: "to be repeated", runFirst: "not run"}[next.Action]
	switch {
	case s.Stale && len(s.Missing) > 0:
		return suite.NotJudged, "Its attempt no longer counts: it needs " + strings.Join(s.Missing, ", ")
	case s.Stale:
		return suite.NotJudged, "Its attempt no longer counts: repeat it"
	case len(s.Missing) > 0:
		return suite.NotApplicable, "Not available: it needs " + strings.Join(s.Missing, ", ")
	case len(problems) > 0:
		breaches := 0
		for _, f := range problems {
			if f.Outcome == suite.NotMet {
				breaches++
			}
		}
		var words []string
		tone := suite.Departs
		if breaches > 0 {
			tone = suite.NotMet
			words = append(words, plural(breaches, "breach", "breaches"))
		}
		if n := len(problems) - breaches; n > 0 {
			words = append(words, plural(n, "recommendation not followed", "recommendations not followed"))
		}
		if pending {
			words = append(words, left)
		}
		return tone, strings.Join(words, ", ")
	case pending:
		return suite.NotJudged, capital(left)
	case has(suite.Permissive):
		return suite.Permissive, "Accepted, but debatable"
	case has(suite.Met):
		return suite.Met, "No breach found"
	case has(suite.Recorded):
		return suite.Recorded, "Recorded"
	}
	return suite.NotJudged, "Nothing could be judged"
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

func (v *reportView) newHeadline() headline {
	count := map[suite.Outcome]int{}
	unsigned := 0
	for _, e := range v.Entries {
		count[e.Outcome]++
		if slices.ContainsFunc(e.Verdicts, func(d suite.Verdict) bool { return d.Unsigned }) {
			unsigned++
		}
	}
	breaches, departures := 0, 0
	for _, f := range v.Findings {
		if f.Outcome == suite.NotMet {
			breaches++
		} else {
			departures++
		}
	}
	due := 0
	for _, t := range v.Tasks {
		if t.Action != declare {
			due += len(t.Items)
		}
	}
	total := len(v.Entries) - count[suite.Manual] - count[suite.NotApplicable]
	pending := count[suite.NotJudged]
	left := fmt.Sprintf("%d of %s without a result", pending, plural(total, "requirement", "requirements"))
	toDo := plural(due, "scenario is", "scenarios are") + " still to be done"

	var h headline
	switch {
	case count[suite.NotMet] > 0:
		h.Tone, h.Title = suite.NotMet, plural(breaches, "breach", "breaches")+" of the profile found"
		h.Details = append(h.Details, plural(count[suite.NotMet], "requirement is", "requirements are")+" not met.")
	case count[suite.Departs] > 0:
		h.Tone, h.Title = suite.Departs, plural(departures, "departure", "departures")+" from the recommendations of the profile"
		h.Details = append(h.Details, "No breach of a requirement was found in what was judged.")
	case pending == total:
		h.Tone, h.Title = suite.NotJudged, "Nothing is judged yet"
	case pending > 0:
		h.Tone, h.Title = suite.NotJudged, "Incomplete: "+left
		h.Details = append(h.Details, "No breach found in what was judged.")
	case due > 0 || len(v.Stale) > 0:
		h.Tone, h.Title = suite.NotJudged, "Incomplete: "+toDo
		if due == 0 {
			h.Title = "Incomplete: an attempt no longer counts"
		}
		h.Details = append(h.Details, "Every requirement has a result, and no breach was found in what was judged.")
	case len(v.Warnings) > 0:
		h.Tone, h.Title = suite.Departs, "No breach found, but the declarations do not match the answers"
	case count[suite.Permissive] > 0:
		h.Tone, h.Title = suite.Permissive, "No breach found, but one point is debatable"
	default:
		h.Tone, h.Title = suite.Met, "No breach found in what was judged"
	}
	if departures > 0 && h.Tone == suite.NotMet {
		h.Details = append(h.Details, plural(departures, "more problem departs", "more problems depart")+" from a recommendation, not a requirement.")
	}
	if pending > 0 && h.Tone != suite.NotJudged {
		h.Details = append(h.Details, "Incomplete: "+left+".")
	}
	if unsigned > 0 {
		h.Details = append(h.Details, plural(unsigned, "result rests", "results rest")+" on an unsigned message: nothing proves that the IdP sent it.")
	}
	var leftOut []string
	for _, s := range v.Report.Scenarios {
		if len(s.LeftOut) > 0 {
			leftOut = append(leftOut, s.ID)
		}
	}
	if len(leftOut) > 0 {
		h.Details = append(h.Details, "An attempt that no longer counts had a breach: "+strings.Join(leftOut, ", ")+".")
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
