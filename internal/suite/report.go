package suite

import (
	"fmt"
	"slices"
	"time"
)

// Disclaimer goes in every report.
const Disclaimer = "This report shows how the IdP answered the scenarios that were run. It is not a certification, and REFEDS does not endorse this suite."

// Attempt is one run of a scenario. The last one of each scenario is the one judged.
type Attempt struct {
	Scenario  string      `json:"scenario"`
	Exchanges []*Exchange `json:"exchanges"`
}

// Report of a run.
type Report struct {
	Generated    time.Time        `json:"generated"`
	Disclaimer   string           `json:"disclaimer"`
	IdP          string           `json:"idp"`
	Declarations Declarations     `json:"declarations"`
	Tolerance    string           `json:"clock_tolerance"`
	HasNotMet    bool             `json:"has_not_met"`
	Summary      map[Outcome]int  `json:"summary"`
	Warnings     []string         `json:"warnings"`
	Entries      []EntryReport    `json:"entries"`
	Scenarios    []ScenarioReport `json:"scenarios"`
}

// EntryReport is the outcome of an entry over all the scenarios.
type EntryReport struct {
	ID       string    `json:"id"`
	Level    Level     `json:"level"`
	Text     string    `json:"text"`
	Outcome  Outcome   `json:"outcome"`
	Verdicts []Verdict `json:"verdicts"`
	Answers  []string  `json:"answers,omitempty"` // of the tester, for a manual check
}

// ScenarioReport is a scenario with its evidence.
type ScenarioReport struct {
	ID        string      `json:"id"`
	Title     string      `json:"title"`
	Missing   []string    `json:"missing_declarations,omitempty"`
	Attempts  int         `json:"attempts"`
	Verdicts  []Verdict   `json:"verdicts"`
	NotJudged []string    `json:"not_judged,omitempty"` // reasons
	Notes     []string    `json:"notes,omitempty"`
	Exchanges []*Exchange `json:"exchanges,omitempty"`
	Stale     bool        `json:"-"` // it was attempted, but the last attempt does not count with the current settings
}

// precedence of the outcomes when several scenarios settle the same entry.
var precedence = []Outcome{NotMet, Departs, Permissive, Met, Recorded}

// NewReport judges the last attempt of each scenario.
func NewReport(c Settings, idp string, attempts []*Attempt, now time.Time) *Report {
	r := &Report{
		Generated: now.UTC(), Disclaimer: Disclaimer, IdP: idp, Declarations: c.Declarations, Tolerance: c.Tolerance.String(),
		Summary: map[Outcome]int{}, Warnings: []string{}, Entries: []EntryReport{}, Scenarios: []ScenarioReport{},
	}
	byEntry := map[string][]Verdict{}
	reasons := map[string][]Verdict{}
	for _, s := range Scenarios {
		s, missing := s.For(c.Declarations)
		last, count, stale := s.last(c, attempts)
		sr := ScenarioReport{ID: s.ID, Title: s.Title, Missing: missing, Attempts: count, Verdicts: []Verdict{}, Stale: stale || last != nil && len(missing) > 0}
		switch {
		case len(missing) > 0:
			sr.NotJudged = []string{fmt.Sprintf("needs the declarations %v", missing)}
		case stale:
			sr.NotJudged = []string{"the last attempt does not fit the current declarations or clock tolerance: repeat the scenario"}
		default:
			var xs []*Exchange
			if last != nil {
				xs = last.Exchanges
			}
			res := s.Judge(c, xs)
			sr.Verdicts, sr.NotJudged, sr.Notes, sr.Exchanges = append(sr.Verdicts, res.Verdicts...), res.Pending, res.Notes, xs
		}
		for _, v := range sr.Verdicts {
			byEntry[v.Entry] = append(byEntry[v.Entry], v)
		}
		for _, e := range s.Covers {
			if !slices.ContainsFunc(sr.Verdicts, func(v Verdict) bool { return v.Entry == e }) {
				why := "the scenario ran, but nothing in it settled this entry"
				if len(sr.NotJudged) > 0 {
					why = sr.NotJudged[0]
				}
				reasons[e] = append(reasons[e], Verdict{Entry: e, Scenario: s.ID, Outcome: NotJudged, Reason: why})
			}
		}
		r.Scenarios = append(r.Scenarios, sr)
	}

	d := r.contradictions()
	for _, e := range Catalogue {
		er := EntryReport{ID: e.ID, Level: e.Level, Text: e.Text, Verdicts: append([]Verdict{}, byEntry[e.ID]...)}
		switch {
		case e.Manual:
			er.Outcome, er.Answers = Manual, r.manual(e.ID)
		case !e.Applicable(d) && !failed(er.Verdicts):
			er.Outcome, er.Verdicts = NotApplicable, []Verdict{}
		default:
			er.Outcome = worst(er.Verdicts)
			er.Verdicts = append(er.Verdicts, reasons[e.ID]...)
		}
		r.Summary[er.Outcome]++
		r.Entries = append(r.Entries, er)
	}
	r.HasNotMet = r.Summary[NotMet] > 0
	return r
}

// Fits says that the attempt sent the requests of the scenario, already adapted to the declarations, and left its waits.
func (s *Scenario) Fits(c Settings, a *Attempt) bool {
	if len(a.Exchanges) != len(s.Steps) {
		return false
	}
	for i, x := range a.Exchanges {
		step := s.Steps[i]
		if x.Request != step.Request || x.ForceAuthn != step.ForceAuthn {
			return false
		}
		if i > 0 && !x.Sent.IsZero() && x.Sent.Sub(a.Exchanges[i-1].Received) < step.MinWait(c) {
			return false
		}
	}
	return true
}

// last returns the attempt to judge and how many fit. If the last one is stale there is none: the tester had replaced those before it.
func (s *Scenario) last(c Settings, attempts []*Attempt) (last *Attempt, count int, stale bool) {
	for _, a := range attempts {
		if a.Scenario != s.ID {
			continue
		}
		if stale = !s.Fits(c, a); !stale {
			last = a
			count++
		}
	}
	if stale {
		return nil, 0, true
	}
	return last, count, false
}

func failed(vs []Verdict) bool {
	return slices.ContainsFunc(vs, func(v Verdict) bool { return v.Outcome == NotMet || v.Outcome == Departs })
}

func worst(vs []Verdict) Outcome {
	for _, o := range precedence {
		if slices.ContainsFunc(vs, func(v Verdict) bool { return v.Outcome == o }) {
			return o
		}
	}
	return NotJudged
}

// each calls f for every judged exchange, with all that was completed in its session so far, if known.
func (r *Report) each(f func(id string, x *exchange, done []Factor, known bool)) {
	for _, s := range r.Scenarios {
		var done []Factor
		known := true
		for _, x := range s.Exchanges {
			earlier := done
			if x.Answers != nil {
				done = slices.Concat(done, x.Answers.Completed)
			}
			if x := (&exchange{Exchange: x}); x.unready() == "" {
				known = known && (!x.Restarted || x.askedAgain(earlier))
				f(s.ID, x, done, known)
			} else {
				known = false
			}
		}
	}
}

// contradictions warns of identifiers that the declarations rule out, and returns the declarations corrected.
func (r *Report) contradictions() Declarations {
	d := r.Declarations
	r.each(func(id string, x *exchange, _ []Factor, _ bool) {
		if x.has(PHRID) && !d.PHR {
			d.PHR = true
			r.Warnings = append(r.Warnings, id+": the IdP asserted the Phishing-Resistant identifier, but D-2 says that it does not offer it")
		}
		if x.has(GeneralID) && !anyMFA(d) {
			d.General = true
			r.Warnings = append(r.Warnings, id+": the IdP asserted the General identifier, but the declarations say that it offers no MFA")
		}
		if id == "S-18" && x.Request == General && (x.asked(SecondFactor) || x.asked(PHRFactor)) {
			r.Warnings = append(r.Warnings, "S-18: D-3 did not hold: the IdP asked for the second factor. If the device was remembered, do not declare D-3, and R-4.2.4-b will not be applicable")
		}
	})
	return d
}

// manual collects the answers of the tester that bear on a manual entry.
func (r *Report) manual(entry string) (out []string) {
	r.each(func(id string, x *exchange, done []Factor, known bool) {
		if known && (entry == "R-4.1-b" && x.has(GeneralID) || entry == "R-4.1-d" && x.has(PHRID)) {
			out = append(out, fmt.Sprintf("%s: identifier asserted after the user completed %v in the session", id, done))
		}
		if (entry == "R-4.2.5-b" || entry == "R-4.2.5-c") && x.ForceAuthn {
			out = append(out, fmt.Sprintf("%s: the IdP asked for %v; the user completed %v", id, x.Answers.Asked, x.Answers.Completed))
		}
	})
	return out
}
