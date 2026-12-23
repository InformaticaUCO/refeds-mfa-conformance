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
	suite.NotMet, suite.Departs, suite.NotJudged, suite.Met, suite.Recorded, suite.NotApplicable, suite.Manual,
}

// statusText is an outcome as the pages name it, with its meaning and what to do.
type statusText struct{ Name, Meaning string }

var statuses = map[suite.Outcome]statusText{
	suite.NotMet:        {"not met", "The IdP breaks an obligation of the profile. Fix it and repeat the scenarios."},
	suite.Departs:       {"recommendation not followed", "Allowed, but the profile advises against it."},
	suite.NotJudged:     {"not judged", "No result yet, which is not a pass. See “To do” in the summary."},
	suite.Met:           {"met", "Tested, and nothing against it was seen."},
	suite.Recorded:      {"for information", "A fact, neither good nor bad."},
	suite.NotApplicable: {"not applicable", "The IdP or the test users lack it, according to the settings."},
	suite.Manual:        {"manual", "The suite cannot see it. You have to check it."},
}

type reportView struct {
	*suite.Report
	Headline     headline
	Findings     []finding
	Tasks        []task
	Unsigned     int // requirements with a result that rests on an unsigned message
	Stuck        []entryView
	Groups       []group // without the manual entries, first what needs attention
	Manual       group
	Checks       checks      // the manual entries, to answer
	Requirements []entryView // of the groups
	Scenarios    []scenarioWords
	States       []tally  // of the scenarios
	Stale        []string // scenarios whose attempt no longer counts
	Version      string   // empty in a file, which follows no run
	Policy       string
}

// headline sums up the run. Tone is the outcome that gives it colour and icon.
type headline struct {
	Tone  suite.Outcome
	Title string
}

type group struct {
	Outcome suite.Outcome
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
	Result   string // what the tone does not say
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
	v := &reportView{Report: r, Findings: newFindings(r), Checks: newChecks(r), Policy: inMeta(savedCSP)}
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
		g := group{Outcome: o}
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

// resultOf sums up a scenario, with what is still due.
func resultOf(s suite.ScenarioReport, problems []scenarioProblem) (suite.Outcome, string) {
	has := func(o suite.Outcome) bool {
		return slices.ContainsFunc(s.Verdicts, func(d suite.Verdict) bool { return d.Outcome == o })
	}
	next, pending := due(s)
	left := map[action]string{finish: "not finished", doAgain: "to be repeated", runFirst: "not run"}[next.Action]
	switch {
	case s.Stale:
		return suite.NotJudged, "the attempt no longer counts"
	case len(s.Missing) > 0:
		return suite.NotApplicable, "needs " + strings.Join(s.Missing, ", ")
	case slices.ContainsFunc(problems, func(p scenarioProblem) bool { return p.Outcome == suite.NotMet }):
		return suite.NotMet, left
	case len(problems) > 0:
		return suite.Departs, left
	case pending:
		return suite.NotJudged, left
	case has(suite.Met):
		return suite.Met, ""
	case has(suite.Recorded):
		return suite.Recorded, ""
	}
	return suite.NotJudged, "the case did not come up"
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

func (v *reportView) newHeadline() headline {
	count := map[suite.Outcome]int{}
	for _, e := range v.Entries {
		count[e.Outcome]++
		if slices.ContainsFunc(e.Verdicts, func(d suite.Verdict) bool { return d.Unsigned }) {
			v.Unsigned++
		}
	}
	due := slices.ContainsFunc(v.Tasks, func(t task) bool { return t.Action != declare })
	incomplete, also := count[suite.NotJudged] > 0 || due || len(v.Stale) > 0, ""
	if incomplete {
		also = ", and the test is incomplete"
	}
	leftOut := slices.ContainsFunc(v.Report.Scenarios, func(s suite.ScenarioReport) bool { return len(s.LeftOut) > 0 })
	switch {
	case count[suite.NotMet] > 0:
		return headline{suite.NotMet, "The IdP does not meet the profile" + also}
	case count[suite.Departs] > 0:
		return headline{suite.Departs, "The IdP does not follow every recommendation" + also}
	case leftOut:
		return headline{suite.NotJudged, "Incomplete: an attempt that no longer counts had a requirement not met"}
	case count[suite.NotJudged] == len(v.Entries)-count[suite.Manual]-count[suite.NotApplicable]:
		return headline{suite.NotJudged, "Nothing is judged yet"}
	case incomplete:
		return headline{suite.NotJudged, "Incomplete: no problem found so far"}
	case len(v.Warnings) > 0:
		return headline{suite.Departs, "No problem found, but the declarations do not match the answers"}
	}
	return headline{suite.Met, "No problem found in what was judged"}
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
