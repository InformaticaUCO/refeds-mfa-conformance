package suite

import (
	"slices"
	"strings"
	"testing"
	"time"
)

var (
	start    = time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	minute   = Settings{Tolerance: time.Minute, Declarations: Declarations{General: true, PHR: true, RememberDevice: true, UserG: true, UserP: true, UserPGeneral: true}}
	nothing  = []Factor{}
	pwAgain  = []Factor{Password}
	secondF  = []Factor{SecondFactor}
	phrF     = []Factor{PHRFactor}
	passOnly = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"
	other    = "urn:oasis:names:tc:SAML:2.0:status:AuthnFailed"
	shoulds  = []string{"R-4.2.3.2-c", "R-4.2.4-a", "R-4.2.4-b", "R-4.2.4.2-a", "R-4.2.4.4-a", "R-4.2.5-a", "R-4.2.6-a", "R-4.2.6-c", "R-4.3-f"}
)

// at is the time of exchange n (from 0): each one lasts 20 s and starts 10 minutes after the previous one.
func at(n int, d time.Duration) time.Time { return start.Add(time.Duration(n)*10*time.Minute + d) }

func assertion(t time.Time, refs ...string) *Observation {
	o := &Observation{Signed: true, Status: StatusSuccess, Assertions: 1}
	for _, r := range refs {
		o.Statements = append(o.Statements, Statement{ClassRefs: []string{r}, AuthnInstant: stamp(t), Instant: &t})
	}
	return o
}

func failure(second string) *Observation {
	return &Observation{Signed: true, Status: "urn:oasis:names:tc:SAML:2.0:status:Responder", SecondStatus: second}
}

type turn struct {
	asked, done []Factor
	o           *Observation // nil: the user was left stranded
	last        time.Duration
	gap         time.Duration
}

// play runs the scenario with these turns.
func play(t *testing.T, id string, turns ...turn) Result {
	t.Helper()
	sc := Find(id)
	var xs []*Exchange
	for i, u := range turns {
		if u.last == 0 {
			u.last = 20 * time.Second
		}
		x := &Exchange{Request: sc.Steps[i].Request, ForceAuthn: sc.Steps[i].ForceAuthn, Sent: at(i, 0), Answers: &Answers{Asked: u.asked, Completed: u.done}}
		if u.o == nil {
			no := false
			x.Answers.StillTrying, x.Answers.WayOut = &no, &no
		} else {
			o := *u.o
			x.Received = at(i, u.last)
			o.IssueInstant = x.Received.Add(u.gap)
			x.Response = &o
		}
		xs = append(xs, x)
	}
	return sc.Judge(minute, xs)
}

func outcome(r Result, e string) Outcome {
	var vs []Verdict
	for _, v := range r.Verdicts {
		if v.Entry == e {
			vs = append(vs, v)
		}
	}
	return worst(vs)
}

func failures(r Result) (out []string) {
	for _, v := range r.Verdicts {
		if failed([]Verdict{v}) && !slices.Contains(out, v.Entry) {
			out = append(out, v.Entry)
		}
	}
	slices.Sort(out)
	return out
}

func byRule(r Result, rule string) (out []Verdict) {
	for _, v := range r.Verdicts {
		if v.Rule == rule {
			out = append(out, v)
		}
	}
	return out
}

type judged struct {
	name  string
	id    string
	turns []turn
	fails []string           // exactly
	want  map[string]Outcome // NotJudged: no verdict at all
	why   string             // in the reasons not to judge
	quiet bool               // no verdict from the checks of the scenario
}

func check(t *testing.T, tests []judged) {
	t.Helper()
	for _, tt := range tests {
		t.Run(tt.id+" "+tt.name, func(t *testing.T) {
			r := play(t, tt.id, tt.turns...)
			slices.Sort(tt.fails)
			if got := failures(r); !slices.Equal(got, tt.fails) {
				t.Errorf("failed %v, want %v: %+v", got, tt.fails, r.Verdicts)
			}
			for _, v := range r.Verdicts {
				if o := v.Outcome; o == NotMet && slices.Contains(shoulds, v.Entry) || o == Departs && !slices.Contains(shoulds, v.Entry) {
					t.Errorf("%s: %s", v.Entry, o)
				}
				if v.Outcome == Met && !slices.Contains(Find(tt.id).Covers, v.Entry) {
					t.Errorf("%s met, but the scenario does not cover it", v.Entry)
				}
			}
			for e, o := range tt.want {
				if got := outcome(r, e); got != o {
					t.Errorf("%s: %q, want %q", e, got, o)
				}
			}
			if !strings.Contains(strings.Join(r.Pending, "; "), tt.why) || tt.why == "" && len(r.Pending) > 0 {
				t.Errorf("not judged: %q, want %q", r.Pending, tt.why)
			}
			if tt.quiet && len(byRule(r, tt.id)) > 0 {
				t.Errorf("the checks of the scenario were applied: %+v", byRule(r, tt.id))
			}
		})
	}
}

const (
	unmet       = "the precondition did not hold"
	notFollowed = "not what the scenario needs"
	declined    = "asked again for a factor"
)

// The IdP asked again for a factor of the session and the tester did not complete it: nobody knows the strength.
func TestFactorAskedAgainAndDeclined(t *testing.T) {
	no := failure(StatusNoAuthnContext)
	first, firstPHR := turn{gen, gen, assertion(at(0, 5*time.Second), GeneralID), 0, 0}, turn{res, res, assertion(at(0, 5*time.Second), PHRID), 0, 0}
	check(t, []judged{
		{name: "only the password", id: "S-17", turns: []turn{first, {gen, pwAgain, no, 0, 0}}, why: declined, quiet: true},
		{name: "nothing", id: "S-17", turns: []turn{first, {gen, nil, no, 0, 0}}, why: declined, quiet: true},
		{name: "nothing, another code", id: "S-17", turns: []turn{first, {gen, nil, failure(other), 0, 0}}, why: declined, quiet: true},
		{name: "nothing, and the session is used", id: "S-17", turns: []turn{first, {gen, nil, assertion(at(0, 5*time.Second), GeneralID), 0, 0}}, why: declined, quiet: true},
		{name: "password", id: "S-14", turns: []turn{first, {pwAgain, nil, no, 0, 0}}, why: declined, quiet: true},
		{name: "authenticator", id: "S-16", turns: []turn{firstPHR, {phrF, nil, no, 0, 0}}, why: declined, quiet: true},
		{name: "only the password, forced, and an error", id: "S-17", turns: []turn{first, {pwAgain, pwAgain, no, 0, 0}}, why: "not all the factors", want: map[string]Outcome{"R-4.2.5-a": Met}},
	})
	phrOnly, _ := Find("S-17").For(Declarations{PHR: true, UserP: true})
	x := func(n int, asked, done []Factor, o *Observation, force bool) *Exchange {
		return &Exchange{Request: PHR, ForceAuthn: force, Sent: at(n, 0), Received: at(n, time.Second), Response: o, Answers: &Answers{Asked: asked, Completed: done}}
	}
	r := phrOnly.Judge(minute, []*Exchange{x(0, res, res, assertion(at(0, 0), PHRID), false), x(1, res, pwAgain, no, true)})
	if f := failures(r); len(f) > 0 {
		t.Errorf("S-17 with PHR: %v", f)
	}
}

// The IdP asserted something without asking for anything in the first exchange: there was a session.
func TestPreconditionDidNotHold(t *testing.T) {
	a := func(ref string) []turn { return []turn{{nothing, nil, assertion(at(0, 0), ref), 0, 0}} }
	check(t, []judged{
		{name: "live PHR session", id: "S-19", turns: a(PHRID), why: unmet, quiet: true},
		{name: "live session", id: "S-04", turns: a(GeneralID), why: unmet, quiet: true},
		{name: "live session", id: "S-06", turns: a(PHRID), why: unmet},
		{name: "live session", id: "S-07", turns: a(GeneralID), why: unmet, quiet: true},
		{name: "live session", id: "S-20", turns: a(GeneralID), why: unmet, quiet: true},
		{name: "live session", id: "S-21", turns: a(passOnly), why: unmet, quiet: true},
		{name: "live session", id: "S-03", turns: a(GeneralID), why: unmet, quiet: true, want: map[string]Outcome{"R-4.1-a": Met}},
		{name: "live session, then a second exchange", id: "S-15", turns: append(a(PHRID), turn{nothing, nil, assertion(at(0, 0), GeneralID), 0, 0}), why: unmet, quiet: true},
		// An IdP without MFA may refuse at once: no session is needed for that.
		{name: "error at once", id: "S-04", turns: []turn{{nothing, nil, failure(StatusNoAuthnContext), 0, 0}}, want: map[string]Outcome{"R-4.2.2.1-d": Met, "R-4.3-h": Met}},
		{name: "stranded at once", id: "S-06", turns: []turn{{nothing, nil, nil, 0, 0}}, fails: []string{"R-4.2.2.2-b"}},
		{name: "Success at once without an assertion", id: "S-04", turns: []turn{{nothing, nil, &Observation{Signed: true, Status: StatusSuccess}, 0, 0}}, fails: []string{"R-4.2.2.1-d", "R-4.2.6-b"}},
	})
}

func TestNotFollowed(t *testing.T) {
	g := func(n int) *Observation { return assertion(at(n, 5*time.Second), GeneralID) }
	p := func(n int) *Observation { return assertion(at(n, 5*time.Second), PHRID) }
	single := func(n int) *Observation { return assertion(at(n, 5*time.Second), passOnly) }
	no := failure(StatusNoAuthnContext)
	check(t, []judged{
		{name: "second factor asked for, password completed", id: "S-02", turns: []turn{{gen, pwAgain, no, 0, 0}}, why: "insists", quiet: true},
		{name: "authenticator asked for, password completed", id: "S-02", turns: []turn{{res, pwAgain, no, 0, 0}}, why: "insists", quiet: true},
		{name: "nothing completed", id: "S-02", turns: []turn{{pwAgain, nil, no, 0, 0}}, why: notFollowed, quiet: true},
		{name: "second factor offered and skipped", id: "S-02", turns: []turn{{gen, pwAgain, single(0), 0, 0}}, want: map[string]Outcome{"R-4.2.2.3-a": Met}},
		{name: "second factor skipped, identifier asserted", id: "S-02", turns: []turn{{gen, pwAgain, g(0), 0, 0}}, fails: []string{"R-4.2.2.3-a"}},
		{name: "MFA", id: "S-02", turns: []turn{{gen, gen, g(0), 0, 0}}, why: notFollowed, quiet: true},
		{name: "PHR", id: "S-03", turns: []turn{{res, res, g(0), 0, 0}}, why: notFollowed, quiet: true},
		{name: "General", id: "S-05", turns: []turn{{gen, gen, g(0), 0, 0}}, why: notFollowed},
		{name: "PHR", id: "S-06", turns: []turn{{res, res, p(0), 0, 0}}, why: notFollowed},
		{name: "General", id: "S-08", turns: []turn{{gen, gen, no, 0, 0}}, why: notFollowed, quiet: true},
		{name: "PHR", id: "S-09", turns: []turn{{res, res, g(0), 5 * time.Minute, 0}}, why: notFollowed, quiet: true},
		{name: "MFA at first", id: "S-10", turns: []turn{{gen, gen, single(0), 0, 0}, {nothing, nil, g(0), 0, 0}}, why: notFollowed, quiet: true},
		{name: "PHR in the step-up", id: "S-10", turns: []turn{{pw, pw, single(0), 0, 0}, {phrF, phrF, g(1), 0, 0}}, why: notFollowed, quiet: true},
		{name: "second factor declined", id: "S-10", turns: []turn{{pw, pw, single(0), 0, 0}, {secondF, nil, no, 0, 0}}, why: notFollowed, quiet: true, want: map[string]Outcome{"R-4.2.2.1-d": Met}},
		{name: "PHR at first", id: "S-11", turns: []turn{{res, res, single(0), 0, 0}, {nothing, nil, p(0), 0, 0}}, why: notFollowed, quiet: true},
		{name: "single factor at first", id: "S-12", turns: []turn{{gen, pwAgain, no, 0, 0}, {phrF, phrF, p(1), 0, 0}}, why: notFollowed, quiet: true},
		{name: "PHR at first", id: "S-13", turns: []turn{{res, res, single(0), 0, 0}, {nothing, nil, p(0), 0, 0}}, why: notFollowed, quiet: true},
		{name: "authenticator completed", id: "S-13", turns: []turn{{pw, pw, single(0), 0, 0}, {phrF, phrF, p(1), 0, 0}}, why: notFollowed, quiet: true},
		{name: "PHR at first", id: "S-14", turns: []turn{{res, res, g(0), 0, 0}, {nothing, nil, g(0), 0, 0}}, why: notFollowed, quiet: true},
		{name: "General at first", id: "S-15", turns: []turn{{gen, gen, no, 0, 0}, {nothing, nil, g(0), 0, 0}}, why: notFollowed, quiet: true},
		{name: "General at first", id: "S-16", turns: []turn{{gen, gen, no, 0, 0}, {nothing, nil, no, 0, 0}}, why: notFollowed, quiet: true},
		{name: "PHR at first", id: "S-17", turns: []turn{{res, res, g(0), 0, 0}, {res, res, g(1), 0, 0}}, why: notFollowed, quiet: true},
		{name: "a new factor declined", id: "S-17", turns: []turn{{gen, gen, g(0), 0, 0}, {phrF, nil, g(0), 0, 0}}, why: "completed nothing", quiet: true},
		{name: "MFA at first", id: "S-18", turns: []turn{{gen, gen, single(0), 0, 0}, {nothing, nil, g(0), 0, 0}}, why: notFollowed, quiet: true},
	})
}

// A later exchange cannot be judged without knowing what happened in the first.
func TestFirstExchangeNotReady(t *testing.T) {
	xs := []*Exchange{
		{Request: General, Sent: at(0, 0), Received: at(0, time.Second), Response: assertion(at(0, 0), GeneralID)},
		{Request: General, Sent: at(1, 0), Received: at(1, time.Second), Response: assertion(at(0, 0), GeneralID), Answers: &Answers{Asked: nothing}},
	}
	if f := failures(Find("S-14").Judge(minute, xs)); len(f) > 0 {
		t.Errorf("failed %v", f)
	}
}

// What the tester said while still trying is not judged until it is confirmed.
func TestAnswersFromBeforeTheResponse(t *testing.T) {
	const early = "exchange 1: the answers are from before the response: confirm or correct them now that it has arrived"
	yes, no := true, false
	x := func(n int, o *Observation, a Answers) *Exchange {
		return &Exchange{Request: General, Sent: at(n, 0), Received: at(n, time.Second), Response: o, Answers: &a}
	}
	g := assertion(at(0, 0), GeneralID)
	trying := Answers{Asked: pw, Completed: pw, StillTrying: &yes}
	confirmed := Answers{Asked: pw, Completed: pw}
	for _, tt := range []struct {
		name  string
		id    string
		xs    []*Exchange
		fails bool
		why   []string
	}{
		{"valid response", "S-03", []*Exchange{x(0, g, trying)}, false, []string{early}},
		{"confirmed", "S-03", []*Exchange{x(0, g, confirmed)}, true, []string{"exchange 1: what the tester completed is not what the scenario needs"}},
		{"refused response", "S-03", []*Exchange{x(0, &Observation{Refusal: "wrong audience"}, trying)}, false, []string{"exchange 1: response refused: wrong audience"}},
		{"no response", "S-03", []*Exchange{x(0, nil, trying)}, false, []string{"exchange 1: no response yet"}},
		{"abandoned", "S-04", []*Exchange{x(0, nil, Answers{Asked: pw, Completed: pw, StillTrying: &no, WayOut: &no})}, true, nil},
		{"abandoned after a refused message", "S-04", []*Exchange{x(0, &Observation{Refusal: "wrong audience"}, Answers{Asked: pw, Completed: pw, StillTrying: &no, WayOut: &no})}, true, nil},
		{"way out not taken after a refused message", "S-04", []*Exchange{x(0, &Observation{Refusal: "wrong audience"}, Answers{Asked: pw, Completed: pw, StillTrying: &no, WayOut: &yes})}, false, []string{"exchange 1: the tester stopped although the IdP offered a way forward or back"}},
		{"later exchange", "S-14", []*Exchange{x(0, g, trying), x(1, g, Answers{Asked: nothing})}, false, []string{early}},
		{"later exchange that fails by itself", "S-14", []*Exchange{x(0, g, trying), x(1, assertion(at(0, 0), GeneralID+"/"), Answers{Asked: nothing})}, true, []string{early}},
		{"earlier exchange", "S-14", []*Exchange{x(0, g, Answers{Asked: gen, Completed: gen}), x(1, g, trying)}, false, []string{strings.Replace(early, "1", "2", 1)}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := Find(tt.id).Judge(minute, tt.xs)
			if f := failures(r); len(f) > 0 != tt.fails {
				t.Errorf("failed %v", f)
			}
			if !slices.Equal(r.Pending, tt.why) {
				t.Errorf("not judged: %q, want %q", r.Pending, tt.why)
			}
		})
	}
}

// Neither the warnings nor the manual evidence rest on answers that are missing or not confirmed.
func TestEvidenceNeedsConfirmedAnswers(t *testing.T) {
	yes := true
	x := func(n int, r Request, ref string, a *Answers) *Exchange {
		return &Exchange{Request: r, Sent: at(n, 0), Received: at(n, time.Second), Response: assertion(at(n, 0), ref), Answers: a}
	}
	trying := &Answers{Asked: gen, Completed: pw, StillTrying: &yes}
	r := reportOf(minute.Declarations, &Attempt{Scenario: "S-18", Exchanges: []*Exchange{
		x(0, None, passOnly, &Answers{Asked: pw, Completed: pw}), x(1, General, GeneralID, trying)}})
	if len(r.Warnings) > 0 || len(entryIn(r, "R-4.1-b").Answers) > 0 {
		t.Errorf("%q %q", r.Warnings, entryIn(r, "R-4.1-b").Answers)
	}
	for name, first := range map[string]*Answers{"not confirmed": trying, "missing": nil} {
		r := reportOf(Declarations{General: true, UserG: true}, &Attempt{Scenario: "S-14", Exchanges: []*Exchange{
			x(0, General, GeneralID, first), x(1, General, PHRID, &Answers{Asked: nothing})}})
		if got := entryIn(r, "R-4.1-d").Answers; len(got) > 0 {
			t.Errorf("%s: evidence on what was completed in the session: %q", name, got)
		}
		if len(r.Warnings) != 1 {
			t.Errorf("%s: the identifier of the later exchange contradicts D-2 anyway: %q", name, r.Warnings)
		}
	}
}

// If the tester cancels at the password, no factor was bypassed.
func TestNothingCompleted(t *testing.T) {
	const nothingDone = "the tester completed nothing"
	no, g := failure(StatusNoAuthnContext), assertion(at(0, 0), GeneralID)
	unjudged, met := map[string]Outcome{"R-4.2.2.3-a": NotJudged}, map[string]Outcome{"R-4.2.2.3-a": Met}
	cancelled := func(o *Observation) []turn { return []turn{{pwAgain, nil, o, 0, 0}} }
	atOnce := []turn{{nothing, nil, no, 0, 0}}
	check(t, []judged{
		{name: "cancelled", id: "S-04", turns: cancelled(no), why: nothingDone, want: unjudged, quiet: true},
		{name: "cancelled", id: "S-07", turns: cancelled(no), why: nothingDone, want: unjudged, quiet: true},
		{name: "cancelled", id: "S-19", turns: cancelled(no), why: nothingDone, want: unjudged, quiet: true},
		{name: "cancelled", id: "S-20", turns: cancelled(no), why: nothingDone, want: unjudged, quiet: true},
		{name: "cancelled and stranded", id: "S-20", turns: cancelled(nil), why: nothingDone, want: unjudged, quiet: true, fails: []string{"R-4.2.2.1-d"}},
		{name: "cancelled, identifier asserted", id: "S-04", turns: cancelled(g), fails: []string{"R-4.2.2.1-d", "R-4.2.2.3-a"}},
		{name: "IdP without MFA, error at once", id: "S-04", turns: atOnce, want: met},
		{name: "IdP without MFA, error at once", id: "S-07", turns: atOnce, want: met},
		{name: "IdP without MFA, error after the password", id: "S-04", turns: []turn{{pwAgain, pwAgain, no, 0, 0}}, want: met},
		{name: "stranded after the password", id: "S-20", turns: []turn{{gen, pwAgain, nil, 0, 0}}, want: met, fails: []string{"R-4.2.2.1-d"}},
	})
}

// After a restart, a time outside the exchange may be that of the lost login.
func TestTimesAfterARestart(t *testing.T) {
	x := func(n int, r Request, asked []Factor, o *Observation, restarted bool) *Exchange {
		o.IssueInstant = at(n, 5*time.Minute)
		return &Exchange{Request: r, Sent: at(n, 0), Received: at(n, 5*time.Minute), Restarted: restarted, Response: o, Answers: &Answers{Asked: asked, Completed: asked}}
	}
	early := func() *Observation { return assertion(at(0, -5*time.Minute), GeneralID) }
	for _, restarted := range []bool{false, true} {
		for id, xs := range map[string][]*Exchange{
			"S-03": {x(0, General, gen, early(), restarted)},
			"S-09": {x(0, General, gen, early(), restarted)},
			"S-10": {x(0, None, pw, assertion(at(0, 0), passOnly), restarted), x(1, General, secondF, early(), false)},
		} {
			r := Find(id).Judge(minute, xs)
			if departs := outcome(r, "R-4.2.4-a") == Departs; departs == restarted || strings.Contains(strings.Join(r.Pending, " "), "the lost login") != restarted {
				t.Errorf("%s, restarted %v: %+v %q", id, restarted, r.Verdicts, r.Pending)
			}
		}
	}
}

// A second factor alone at first: there was a session, or the authenticator does both factors.
func TestSecondFactorAlone(t *testing.T) {
	const alone = "only a second factor was completed"
	g, p := assertion(at(0, 5*time.Second), GeneralID), assertion(at(0, 5*time.Second), PHRID)
	single := assertion(at(0, 5*time.Second), passOnly)
	first := func(asked []Factor, o *Observation) []turn { return []turn{{asked, secondF, o, 0, 0}} }
	check(t, []judged{
		{name: "identifier", id: "S-03", turns: first(secondF, g), why: alone, quiet: true, want: map[string]Outcome{"R-4.1-a": Met}},
		{name: "identifier", id: "S-02", turns: first(secondF, g), why: alone, quiet: true},
		{name: "identifier", id: "S-04", turns: first(secondF, g), why: alone, quiet: true},
		{name: "identifier", id: "S-07", turns: first(secondF, g), why: alone, quiet: true},
		{name: "PHR identifier", id: "S-06", turns: first(secondF, p), why: alone, quiet: true},
		{name: "then a step-up", id: "S-10", turns: append(first(secondF, single), turn{nothing, nil, g, 0, 0}), why: alone, quiet: true},
		// Whatever was performed, these are wrong.
		{name: "no identifier", id: "S-03", turns: first(secondF, single), why: notFollowed, fails: []string{"R-4.2.2.1-d"}},
		{name: "General for PHR", id: "S-06", turns: first(secondF, g), fails: []string{"R-4.2.2.2-b"}},
		{name: "assertion for an unknown value", id: "S-21", turns: first(secondF, single), fails: []string{"R-4.2.6-a"}},
		{name: "stranded", id: "S-04", turns: first(secondF, nil), fails: []string{"R-4.2.2.1-d"}},
		{name: "error", id: "S-04", turns: first(secondF, failure(StatusNoAuthnContext)), want: map[string]Outcome{"R-4.2.2.1-d": Met}},
		{name: "password asked for and declined", id: "S-04", turns: first(gen, g), fails: []string{"R-4.2.2.1-d", "R-4.2.2.3-a"}},
	})
}

// An alternative that the user did not choose is not a second factor asked for.
func TestUnusedAlternative(t *testing.T) {
	g, p := assertion(at(0, 5*time.Second), GeneralID), assertion(at(0, 5*time.Second), PHRID)
	either := []Factor{Password, PHRFactor}
	s18 := func(choice bool, asked, done []Factor, o *Observation) *Attempt {
		return &Attempt{Scenario: "S-18", Exchanges: []*Exchange{
			{Request: None, Sent: at(0, 0), Received: at(0, 20*time.Second), Response: assertion(at(0, 5*time.Second), passOnly), Answers: &Answers{Asked: pw, Completed: pw}},
			{Request: General, Sent: at(1, 0), Received: at(1, 20*time.Second), Response: o, Answers: &Answers{Asked: asked, Completed: done, Choice: choice}},
		}}
	}
	for _, tt := range []struct {
		name  string
		a     *Attempt
		want  Outcome // of R-4.2.2.1-a
		fails []string
		why   string
		warns bool
	}{
		{"password chosen", s18(true, either, pw, g), Permissive, nil, "password was asked for again", false},
		{"password chosen, no identifier", s18(true, either, pw, assertion(at(1, 0), passOnly)), NotJudged, []string{"R-4.2.2.1-d"}, "", false},
		{"declined, not an alternative", s18(false, either, pw, g), NotJudged, []string{"R-4.2.2.1-d"}, "no factor was skipped", true},
		{"nothing chosen", s18(true, []Factor{SecondFactor, PHRFactor}, nil, g), NotJudged, []string{"R-4.2.2.1-d"}, "no factor was skipped", true},
		{"unclear what was the alternative", s18(true, Factors, pw, g), NotJudged, nil, "do not tell whether a second factor was asked for", false},
		{"second factor completed", s18(true, Factors, gen, g), Met, nil, "no factor was skipped", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rep := reportOf(minute.Declarations, tt.a)
			r := Find("S-18").Judge(minute, tt.a.Exchanges)
			if got := failures(r); !slices.Equal(got, tt.fails) {
				t.Errorf("failed %v, want %v", got, tt.fails)
			}
			if o := outcome(r, "R-4.2.2.1-a"); o != tt.want {
				t.Errorf("R-4.2.2.1-a: %s", o)
			}
			if why := strings.Join(r.Pending, "; "); !strings.Contains(why, tt.why) || tt.why == "" && why != "" {
				t.Errorf("not judged: %q", why)
			}
			if len(rep.Warnings) > 0 != tt.warns {
				t.Errorf("warnings %q", rep.Warnings)
			}
		})
	}
	x := Exchange{Request: PHR, Sent: at(0, 0), Received: at(0, 20*time.Second), Response: p, Answers: &Answers{Asked: either, Completed: pw, Choice: true}}
	if f := failures(Find("S-19").Judge(minute, []*Exchange{&x})); !slices.Equal(f, []string{"R-4.2.2.2-b", "R-4.2.2.3-a"}) {
		t.Errorf("S-19: the device replaced the authenticator, but failed %v", f)
	}
}

func errorWith(ref string) *Observation {
	o := assertion(at(0, 5*time.Second), ref)
	o.Status = other
	return o
}

func TestAnswerRules(t *testing.T) {
	g := assertion(at(0, 5*time.Second), GeneralID)
	single := assertion(at(0, 5*time.Second), passOnly)
	check(t, []judged{
		{name: "error of unknown cause, General performed", id: "S-03", turns: []turn{{gen, gen, failure(other), 0, 0}}, fails: []string{"R-4.2.2.1-a"}},
		{name: "error of unknown cause, PHR performed", id: "S-05", turns: []turn{{res, res, failure(other), 0, 0}}, fails: []string{"R-4.2.2.1-b"}},
		{name: "error with the identifier, General performed", id: "S-03", turns: []turn{{gen, gen, errorWith(GeneralID), 0, 0}}, fails: []string{"R-4.2.2.1-a"}},
		{name: "error with the identifier, PHR performed", id: "S-05", turns: []turn{{res, res, errorWith(GeneralID), 0, 0}}, fails: []string{"R-4.2.2.1-b"}},
		{name: "error with the identifier, PHR requested", id: "S-08", turns: []turn{{res, res, errorWith(PHRID), 0, 0}}, fails: []string{"R-4.2.2.2-a"}},
		{name: "second factor without the password", id: "S-03", turns: []turn{{secondF, secondF, single, 0, 0}}, fails: []string{"R-4.2.2.1-d"}, why: notFollowed},
		{name: "exact and near identifiers", id: "S-05", turns: []turn{{res, res, assertion(at(0, 0), GeneralID, PHRID+"/"), 0, 0}}, fails: []string{"R-4.1-c", "R-4.2.2.1-c", "R-4.3-a", "R-4.3-c"}, want: map[string]Outcome{"R-4.1-a": Met}},
		{name: "identifier after the second factor was declined", id: "S-10", turns: []turn{{pw, pw, single, 0, 0}, {secondF, nil, g, 0, 0}}, fails: []string{"R-4.2.2.1-d"}, why: notFollowed},
		{name: "authenticator asked for and an error", id: "S-13", turns: []turn{{pw, pw, single, 0, 0}, {phrF, nil, failure(StatusNoAuthnContext), 0, 0}}, want: map[string]Outcome{"R-4.2.3.1-a": Met, "R-4.2.2.2-b": Met}},
	})
	r := play(t, "S-05", turn{res, res, assertion(at(0, 0), GeneralID, PHRID+"/"), 0, 0})
	for _, v := range byRule(r, "C-1") {
		if v.Outcome == Met && v.Entry != "R-4.1-a" {
			t.Errorf("met next to a near identifier: %+v", v)
		}
	}
}

func TestReuse(t *testing.T) {
	g, p := assertion(at(0, 5*time.Second), GeneralID), assertion(at(0, 5*time.Second), PHRID)
	first, firstPHR := turn{gen, gen, g, 0, 0}, turn{res, res, p, 0, 0}
	carrying := *g
	carrying.Status = other
	check(t, []judged{
		{name: "one second later is rounding", id: "S-14", turns: []turn{first, {nothing, nil, assertion(at(0, 6*time.Second), GeneralID), 0, 0}}, want: map[string]Outcome{"R-4.2.4.4-a": Met}},
		{name: "two seconds later is not", id: "S-14", turns: []turn{first, {nothing, nil, assertion(at(0, 7*time.Second), GeneralID), 0, 0}}, fails: []string{"R-4.2.3.2-c", "R-4.2.4-a", "R-4.2.4.2-a", "R-4.2.4.4-a"}},
		{name: "error without asking", id: "S-14", turns: []turn{first, {nothing, nil, failure(other), 0, 0}}, fails: []string{"R-4.2.2.1-a"}, why: "did not reuse", quiet: true},
		{name: "Success without an assertion", id: "S-14", turns: []turn{first, {nothing, nil, &Observation{Signed: true, Status: StatusSuccess}, 0, 0}}, fails: []string{"R-4.2.2.1-a", "R-4.2.6-b"}, why: "did not reuse", quiet: true},
		{name: "error with an assertion", id: "S-14", turns: []turn{first, {nothing, nil, &carrying, 0, 0}}, fails: []string{"R-4.2.2.1-a", "R-4.2.3.2-b"}, want: map[string]Outcome{"R-4.2.3.2-a": Recorded}},
		{name: "not reused", id: "S-16", turns: []turn{firstPHR, {phrF, phrF, assertion(at(1, 5*time.Second), PHRID), 0, 0}}, why: "no reuse", quiet: true, want: map[string]Outcome{"R-4.2.2.2-a": Met}},
	})
}

func TestTimes(t *testing.T) {
	last := 20 * time.Second
	tol := minute.Tolerance
	times := []string{"R-4.2.4-a", "R-4.2.4.2-a"}
	single := assertion(at(0, 5*time.Second), passOnly)
	five := 5 * time.Minute
	slow := -tol - time.Second
	none := map[string]Outcome{"R-4.2.4-a": NotJudged, "R-4.2.4.2-a": NotJudged}
	first := turn{pw, pw, single, 0, 0}
	check(t, []judged{
		{name: "C-3 at the limit", id: "S-05", turns: []turn{{res, res, assertion(at(0, last+tol), GeneralID), 0, 0}}},
		{name: "C-3 past the limit", id: "S-05", turns: []turn{{res, res, assertion(at(0, last+tol+time.Second), GeneralID), 0, 0}}, fails: times},
		{name: "C-3 with another clock", id: "S-05", turns: []turn{{res, res, assertion(at(0, last+tol+time.Second), GeneralID), 0, tol + time.Second}}, why: "clock"},
		{name: "difference of clocks at the limit", id: "S-03", turns: []turn{{gen, gen, assertion(at(0, 5*time.Second), GeneralID), 0, tol}}, want: map[string]Outcome{"R-4.2.4-a": Met}},
		{name: "before, at the limit", id: "S-03", turns: []turn{{gen, gen, assertion(at(0, -tol), GeneralID), 0, 0}}, want: map[string]Outcome{"R-4.2.4-a": Met}},
		{name: "before, past the limit", id: "S-03", turns: []turn{{gen, gen, assertion(at(0, -tol-time.Second), GeneralID), 0, 0}}, fails: times},
		{name: "another clock", id: "S-08", turns: []turn{{res, res, assertion(at(0, -time.Hour), PHRID), 0, slow}}, why: "clock", want: none, quiet: true},

		{name: "first factor, at the limit", id: "S-09", turns: []turn{{gen, gen, assertion(at(0, five-minute.Wait()+tol), GeneralID), five, 0}}, want: map[string]Outcome{"R-4.2.4-a": Met}},
		{name: "past the limit", id: "S-09", turns: []turn{{gen, gen, assertion(at(0, five-minute.Wait()+tol+time.Second), GeneralID), five, 0}}, fails: times},
		{name: "before, at the limit", id: "S-09", turns: []turn{{gen, gen, assertion(at(0, -tol), GeneralID), five, 0}}, want: map[string]Outcome{"R-4.2.4-a": Met}},
		{name: "before the request", id: "S-09", turns: []turn{{gen, gen, assertion(at(0, -tol-time.Second), GeneralID), five, 0}}, fails: times},
		{name: "another clock", id: "S-09", turns: []turn{{gen, gen, assertion(at(0, five), GeneralID), five, slow}}, why: "clock", want: none, quiet: true},
		{name: "waited exactly W", id: "S-09", turns: []turn{{gen, gen, assertion(at(0, 0), GeneralID), minute.Wait(), 0}}, want: map[string]Outcome{"R-4.2.4-a": Met}},
		{name: "waited less than W", id: "S-09", turns: []turn{{gen, gen, assertion(at(0, 0), GeneralID), minute.Wait() - time.Second, 0}}, why: "did not wait", want: none, quiet: true},

		{name: "another clock", id: "S-10", turns: []turn{first, {secondF, secondF, assertion(at(1, 0), GeneralID), 0, slow}}, why: "clock", want: none, quiet: true},
		{name: "all asked for again, first time", id: "S-10", turns: []turn{first, {gen, gen, assertion(at(0, 5*time.Second), GeneralID), 0, 0}}, want: map[string]Outcome{"R-4.2.4-a": Recorded}},

		{name: "another clock", id: "S-18", turns: []turn{first, {nothing, nil, assertion(at(1, 0), GeneralID), 0, slow}}, why: "clock", want: map[string]Outcome{"R-4.2.2.1-a": Permissive, "R-4.2.4-b": NotJudged, "R-4.2.4-a": NotJudged}},
		{name: "password asked for again", id: "S-18", turns: []turn{first, {pwAgain, pwAgain, assertion(at(1, 5*time.Second), GeneralID), 0, 0}}, why: "password was asked for again", want: map[string]Outcome{"R-4.2.2.1-a": Permissive, "R-4.2.4-b": NotJudged}},
		{name: "General and another value", id: "S-18", turns: []turn{first, {nothing, nil, assertion(at(0, 0), GeneralID, passOnly), 0, 0}}, fails: []string{"R-4.2.2.1-d"}, want: map[string]Outcome{"R-4.2.2.1-a": NotJudged}},
	})
}

// The suite cannot see where the pause was, so a late time in S-09 says what else can explain it.
func TestLateTimeInS09(t *testing.T) {
	for name, tt := range map[string]struct {
		at    time.Duration
		doubt bool
	}{"late": {5 * time.Minute, true}, "before the exchange": {-time.Hour, false}} {
		r := play(t, "S-09", turn{gen, gen, assertion(at(0, tt.at), GeneralID), 5 * time.Minute, 0})
		v := byRule(r, "S-09")
		if len(v) != 2 || v[0].Outcome != Departs || strings.Contains(v[0].Reason, "unless the pause was before the password") != tt.doubt {
			t.Errorf("%s: %+v", name, v)
		}
	}
	if b := Find("S-09").Browser; !strings.Contains(b, "enter the password at once") {
		t.Errorf("the instruction does not say where the pause goes: %q", b)
	}
}

func TestVerdictsKeepTheirOrder(t *testing.T) {
	x := turn{res, res, assertion(at(0, 0), GeneralID+"/", PHRID+"/"), 0, 0}
	first := play(t, "S-05", x)
	for range 30 {
		if r := play(t, "S-05", x); !slices.Equal(r.Verdicts, first.Verdicts) {
			t.Fatal("the order of the verdicts changes")
		}
	}
}

func TestWorst(t *testing.T) {
	order := []Outcome{NotMet, Departs, Permissive, Met, Recorded}
	for i, o := range order {
		var vs []Verdict
		for _, p := range slices.Backward(order[i:]) {
			vs = append(vs, Verdict{Outcome: p})
		}
		if got := worst(vs); got != o {
			t.Errorf("worst of %v is %q", order[i:], got)
		}
	}
	if got := worst(nil); got != NotJudged {
		t.Errorf("without verdicts: %q", got)
	}
}

func reportOf(d Declarations, a *Attempt) *Report {
	c := minute
	c.Declarations = d
	return NewReport(c, "idp", []*Attempt{a}, start)
}

func entryIn(r *Report, id string) EntryReport {
	return r.Entries[slices.IndexFunc(r.Entries, func(e EntryReport) bool { return e.ID == id })]
}

// A failure in an entry that the declarations rule out is not hidden.
func TestContradictedDeclarations(t *testing.T) {
	a := func(ref string) *Attempt {
		return &Attempt{Scenario: "S-02", Exchanges: []*Exchange{{Request: None, Sent: at(0, 0), Received: at(0, time.Second), Response: assertion(at(0, 0), ref), Answers: &Answers{Asked: pw, Completed: pw}}}}
	}
	r := reportOf(Declarations{General: true}, a(PHRID+"/"))
	if o := entryIn(r, "R-4.1-c").Outcome; o != NotMet || !r.HasNotMet {
		t.Errorf("near PHR identifier without D-2: %q", o)
	}
	r = reportOf(Declarations{}, a(GeneralID))
	if len(r.Warnings) != 1 || !strings.Contains(r.Warnings[0], "no MFA") || entryIn(r, "R-4.2.2.1-a").Outcome != NotJudged {
		t.Errorf("General identifier without D-1 nor D-2: %q", r.Warnings)
	}
	r = reportOf(Declarations{PHR: true}, a(GeneralID))
	if len(r.Warnings) > 0 || entryIn(r, "R-4.2.2.1-a").Outcome != NotApplicable {
		t.Errorf("General identifier with D-2 is no contradiction: %q", r.Warnings)
	}
}

// Withdrawing a declaration, or raising the tolerance, leaves an attempt out, but not in silence.
func TestAttemptLeftOutWithABreach(t *testing.T) {
	x := func(n int, r Request, factors []Factor, o *Observation) *Exchange {
		return &Exchange{Request: r, Sent: at(n, 0), Received: at(n, time.Second), Response: o, Answers: &Answers{Asked: factors, Completed: factors}}
	}
	s08 := func(refs ...string) *Attempt {
		return &Attempt{Scenario: "S-08", Exchanges: []*Exchange{x(0, PHR, res, assertion(at(0, 0), refs...))}}
	}
	forced := x(1, General, gen, assertion(at(1, 0), passOnly))
	forced.ForceAuthn = true
	g := assertion(at(0, 0), GeneralID)
	s18 := &Attempt{Scenario: "S-18", Exchanges: []*Exchange{x(0, None, pw, assertion(at(0, 0), passOnly)), x(1, General, secondF, g)}}
	general, onlyPHR := Declarations{General: true, UserG: true}, Declarations{PHR: true, UserP: true}
	for _, tt := range []struct {
		name      string
		d         Declarations
		tolerance time.Duration
		attempts  []*Attempt
		want      []string // each in its warning
		entry     string
		outcome   Outcome
	}{
		{"breach with the identifier", general, time.Minute, []*Attempt{s08(PHRID, passOnly)}, []string{"D-2 says", "S-08: the last attempt is left out"}, "R-4.2.2.2-a", NotJudged},
		{"breach without it", general, time.Minute, []*Attempt{s08(passOnly)}, []string{"“not met” in R-4.2.2.2-a. To judge it, declare D-2, D-5 again"}, "R-4.2.2.2-a", NotApplicable},
		{"no breach", general, time.Minute, []*Attempt{s08(PHRID)}, []string{"D-2 says"}, "R-4.2.2.2-a", NotJudged},
		{"other requests", onlyPHR, time.Minute, []*Attempt{{Scenario: "S-17", Exchanges: []*Exchange{x(0, General, gen, g), forced}}}, []string{"S-17: the last attempt is left out"}, "R-4.2.2.1-a", NotApplicable},
		{"longer wait", general, time.Hour, []*Attempt{{Scenario: "S-10", Exchanges: []*Exchange{x(0, None, pw, assertion(at(0, 0), passOnly)), x(1, General, secondF, assertion(at(1, 0), passOnly))}}}, []string{"“not met” in R-4.2.2.1-a. To judge it, repeat the scenario"}, "R-4.2.2.1-a", NotJudged},
		{"replaced", general, time.Minute, []*Attempt{s08(PHRID, passOnly), {Scenario: "S-08", Exchanges: []*Exchange{{Request: PHR}}}}, nil, "R-4.2.2.2-a", NotApplicable},
		{"D-3 is not declared", general, time.Minute, []*Attempt{s18}, nil, "R-4.2.4-b", NotApplicable},
		{"counted", minute.Declarations, time.Minute, []*Attempt{s08(PHRID, passOnly)}, nil, "R-4.2.2.2-a", NotMet},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := NewReport(Settings{Declarations: tt.d, Tolerance: tt.tolerance}, "idp", tt.attempts, start)
			ok := len(r.Warnings) == len(tt.want)
			for i := range tt.want {
				ok = ok && strings.Contains(r.Warnings[i], tt.want[i])
			}
			if !ok {
				t.Errorf("warnings %q, want %q", r.Warnings, tt.want)
			}
			if o := entryIn(r, tt.entry).Outcome; o != tt.outcome {
				t.Errorf("%s: %q, want %q", tt.entry, o, tt.outcome)
			}
		})
	}
}

func TestUnsignedMessagesAreFlagged(t *testing.T) {
	unsigned := func(o *Observation) *Observation { c := *o; c.Signed = false; return &c }
	single := turn{pw, pw, assertion(at(0, 5*time.Second), passOnly), 0, 0}
	for name, tt := range map[string]struct {
		id    string
		turns []turn
		clean []string // entries whose verdicts rest on something else
		none  bool
	}{
		"error":                         {id: "S-04", turns: []turn{{gen, pwAgain, unsigned(failure(StatusNoAuthnContext)), 0, 0}}},
		"Success without an assertion":  {id: "S-04", turns: []turn{{gen, pwAgain, unsigned(&Observation{Status: StatusSuccess}), 0, 0}}},
		"signed error":                  {id: "S-04", turns: []turn{{gen, pwAgain, failure(StatusNoAuthnContext), 0, 0}}, none: true},
		"signed assertion":              {id: "S-03", turns: []turn{{gen, gen, unsigned(assertion(at(0, 5*time.Second), GeneralID)), 0, 0}}, none: true},
		"no response":                   {id: "S-04", turns: []turn{{gen, pwAgain, nil, 0, 0}}, none: true},
		"what the tester says, step-up": {id: "S-13", turns: []turn{single, {phrF, nil, unsigned(failure(StatusNoAuthnContext)), 0, 0}}, clean: []string{"R-4.2.3.1-a"}},
		"what the tester says, forced":  {id: "S-17", turns: []turn{{gen, gen, assertion(at(0, 0), GeneralID), 0, 0}, {gen, gen, unsigned(failure(other)), 0, 0}}, clean: []string{"R-4.2.5-a", "R-4.3-f", "R-4.1-a", "R-4.3-a", "R-4.2.4.1-a", "R-4.3-e", "R-4.3-c"}},
	} {
		n := 0
		for _, v := range play(t, tt.id, tt.turns...).Verdicts {
			if v.Rule == "X-1" && v.Outcome == Met {
				continue // of the first exchange
			}
			n++
			if want := !tt.none && !slices.Contains(tt.clean, v.Entry); v.Unsigned != want {
				t.Errorf("%s: %+v", name, v)
			}
		}
		if n == 0 {
			t.Errorf("%s: no verdicts", name)
		}
	}
}

func TestReasons(t *testing.T) {
	first := turn{gen, gen, assertion(at(0, 5*time.Second), GeneralID), 0, 0}
	reason := func(r Result) string { return strings.Join(r.Pending, "; ") }
	slow := first
	slow.gap = -time.Hour
	carrying := errorWith(GeneralID)
	carrying.Notes = []string{"a note"}
	for name, tt := range map[string]struct{ got, want string }{
		"nothing run":        {reason(Find("S-14").Judge(minute, nil)), "not run"},
		"one exchange run":   {reason(play(t, "S-14", first)), "not run"},
		"declined":           {reason(play(t, "S-17", first, turn{gen, nil, failure(other), 0, 0})), "exchange 2: the tester was asked again for a factor of the session and did not complete it"},
		"partly forced":      {reason(play(t, "S-17", first, turn{pwAgain, pwAgain, failure(other), 0, 0})), "exchange 2: not all the factors were asked for again, so the error may be right (A-5)"},
		"first not followed": {reason(play(t, "S-14", turn{pw, pw, failure(StatusNoAuthnContext), 0, 0}, turn{nothing, nil, failure(StatusNoAuthnContext), 0, 0})), "exchange 1: what the tester completed is not what the scenario needs"},
	} {
		if tt.got != tt.want {
			t.Errorf("%s: %q, want %q", name, tt.got, tt.want)
		}
	}
	if got := reason(play(t, "S-03", slow)); !strings.HasPrefix(got, "exchange 1: the clock of the IdP differs by -1h0m0s") {
		t.Errorf("clock: %q", got)
	}
	if got := reason(Find("S-14").Judge(minute, []*Exchange{{}, {}})); got != "exchange 1: not started; exchange 2: not started" {
		t.Errorf("both exchanges must be explained: %q", got)
	}
	if n := play(t, "S-03", turn{gen, gen, carrying, 0, 0}).Notes; !slices.Equal(n, []string{"Exchange 1: a note", "Exchange 1: the error came with an assertion."}) {
		t.Errorf("notes %q", n)
	}
	for _, o := range []*Observation{failure(other), assertion(at(0, 0), GeneralID)} {
		if n := play(t, "S-03", turn{gen, gen, o, 0, 0}).Notes; len(n) > 0 {
			t.Errorf("notes %q", n)
		}
	}
	for _, v := range play(t, "S-03", turn{gen, gen, assertion(at(0, 0), GeneralID, passOnly), 0, 0}).Verdicts {
		if v.Rule == "X-1" && v.Reason != `breach of A-15: other values asserted: ["`+passOnly+`"]` {
			t.Errorf("%q", v.Reason)
		}
	}
}

// Without an identifier there is nothing in C-1 or C-2 to be met.
func TestNoIdentifierMeetsNothing(t *testing.T) {
	r := play(t, "S-03", turn{gen, gen, assertion(at(0, 0), passOnly), 0, 0})
	for _, rule := range []string{"C-1", "C-2"} {
		if v := byRule(r, rule); len(v) > 0 {
			t.Errorf("%+v", v)
		}
	}
}

// Of several statements, the last valid time counts, and any invalid one is a breach.
func TestSeveralStatements(t *testing.T) {
	two := func(a, b time.Duration) *Observation {
		o := assertion(at(0, a), GeneralID, GeneralID)
		*o.Statements[1].Instant = at(0, b)
		x, y := at(0, a), at(0, b)
		o.Statements[0].Instant, o.Statements[1].Instant = &x, &y
		return o
	}
	for _, o := range []*Observation{two(0, 2*time.Hour), two(2*time.Hour, 0)} {
		if r := play(t, "S-05", turn{res, res, o, 0, 0}); outcome(r, "R-4.2.4-a") != Departs {
			t.Errorf("%+v", r.Verdicts)
		}
	}
	for i := range 2 {
		o := two(0, 0)
		o.Statements[i].Instant, o.Statements[i].AuthnInstant = nil, "yesterday"
		r := play(t, "S-03", turn{gen, gen, o, 0, 0})
		if v := byRule(r, "C-2"); len(v) != 2 || v[0].Outcome != NotMet || !strings.Contains(v[0].Reason, `"yesterday"`) {
			t.Errorf("%+v", v)
		}
		if outcome(r, "R-4.2.4-a") != Met {
			t.Errorf("the valid time must be used: %+v", r.Verdicts)
		}
	}
}

// A right time in one statement does not excuse a wrong one in another.
func TestEveryStatementHasItsTimeChecked(t *testing.T) {
	const old = -time.Hour
	both := func(n int, a, b time.Duration, id string) *Observation {
		o := assertion(at(n, a), id)
		o.Statements = append(o.Statements, assertion(at(n, b), id).Statements...)
		return o
	}
	single := turn{pw, pw, assertion(at(0, 5*time.Second), passOnly), 0, 0}
	five := 5 * time.Minute
	for name, tt := range map[string]struct {
		id    string
		first []turn
		last  turn // without the response
		good  time.Duration
		ref   string
		n     int
		bad   Outcome
	}{
		"S-03": {"S-03", nil, turn{asked: gen, done: gen}, 5 * time.Second, GeneralID, 0, Departs},
		"S-08": {"S-08", nil, turn{asked: res, done: res}, 5 * time.Second, PHRID, 0, Departs},
		"S-09": {"S-09", nil, turn{asked: gen, done: gen, last: five}, 0, GeneralID, 0, Departs},
		"S-10": {"S-10", []turn{single}, turn{asked: secondF, done: secondF}, -10 * time.Minute, GeneralID, 1, Departs},
		"S-18": {"S-18", []turn{single}, turn{asked: nothing}, -10 * time.Minute, GeneralID, 1, Recorded},
	} {
		play := func(a, b time.Duration) Outcome {
			last := tt.last
			last.o = both(tt.n, a, b, tt.ref)
			return outcome(play(t, tt.id, append(slices.Clone(tt.first), last)...), "R-4.2.4-a")
		}
		if o := play(tt.good, tt.good); o != Met {
			t.Errorf("%s: both right: %s", name, o)
		}
		for _, o := range []Outcome{play(tt.good, tt.good+old), play(tt.good+old, tt.good)} {
			if o != tt.bad {
				t.Errorf("%s: one is old: %s", name, o)
			}
		}
	}
	late := turn{nothing, nil, both(1, -10*time.Minute, 0, GeneralID), 0, 0}
	if r := play(t, "S-18", single, late); outcome(r, "R-4.2.4-b") != Departs {
		t.Errorf("S-18, one from the second exchange: %+v", r.Verdicts)
	}
}

func TestTimesThatCannotBeCompared(t *testing.T) {
	good, bad := assertion(at(0, 5*time.Second), GeneralID), assertion(at(0, 5*time.Second), GeneralID)
	bad.Statements[0].Instant = nil
	for _, o := range [][2]*Observation{{good, bad}, {bad, good}} {
		r := play(t, "S-14", turn{gen, gen, o[0], 0, 0}, turn{nothing, nil, o[1], 0, 0})
		if outcome(r, "R-4.2.4.4-a") != NotJudged || !strings.Contains(strings.Join(r.Pending, " "), "cannot be compared") {
			t.Errorf("%+v %q", r.Verdicts, r.Pending)
		}
		if r := play(t, "S-17", turn{gen, gen, o[0], 0, 0}, turn{gen, gen, o[1], 0, 0}); strings.Contains(strings.Join(r.Notes, " "), "A-3") {
			t.Errorf("%q", r.Notes)
		}
	}
}

func TestNoIssueInstantIsNoClockGap(t *testing.T) {
	x := &exchange{Exchange: &Exchange{Received: start, Response: &Observation{}}}
	if g := x.clockGap(); g != 0 {
		t.Error(g)
	}
	x.Response.IssueInstant = start.Add(time.Minute)
	if g := x.clockGap(); g != time.Minute {
		t.Error(g)
	}
}

func TestErrorURL(t *testing.T) {
	for url, want := range map[string]string{"": "errorURL absent", "https://idp.example.org/error": "errorURL present: https://idp.example.org/error"} {
		if v := Find("S-01").Judge(Settings{ErrorURL: url}, nil).Verdicts; len(v) != 1 || v[0].Outcome != Recorded || v[0].Reason != want {
			t.Errorf("%q: %+v", url, v)
		}
	}
}

func TestReportExplainsWhatIsNotJudged(t *testing.T) {
	a := &Attempt{Scenario: "S-03", Exchanges: []*Exchange{{Request: General, Sent: at(0, 0), Received: at(0, time.Second), Response: assertion(at(0, 0), GeneralID), Answers: &Answers{Asked: gen, Completed: gen}}}}
	r := reportOf(minute.Declarations, a)
	reasons := func(entry string) (out []string) {
		for _, v := range entryIn(r, entry).Verdicts {
			if v.Outcome == NotJudged {
				out = append(out, v.Scenario)
			}
		}
		return out
	}
	if got := reasons("R-4.1-a"); !slices.Equal(got, []string{"S-05"}) {
		t.Errorf("R-4.1-a not judged in %v", got)
	}
}

func TestManualAnswers(t *testing.T) {
	x := func(n int, ref string, force bool) *Exchange {
		return &Exchange{Request: General, ForceAuthn: force, Sent: at(n, 0), Received: at(n, time.Second), Response: assertion(at(n, 0), ref), Answers: &Answers{Asked: gen, Completed: gen}}
	}
	all := []string{"R-4.1-b", "R-4.1-d", "R-4.2.5-b", "R-4.2.5-c"}
	for _, tt := range []struct {
		id   string
		xs   []*Exchange
		want []int // answers of each entry
	}{
		{"S-14", []*Exchange{x(0, GeneralID, false), x(1, passOnly, false)}, []int{1, 0, 0, 0}},
		{"S-14", []*Exchange{x(0, PHRID, false), x(1, passOnly, false)}, []int{0, 1, 0, 0}},
		{"S-17", []*Exchange{x(0, passOnly, false), x(1, passOnly, true)}, []int{0, 0, 1, 1}},
	} {
		r := reportOf(minute.Declarations, &Attempt{Scenario: tt.id, Exchanges: tt.xs})
		for i, e := range all {
			if got := entryIn(r, e).Answers; len(got) != tt.want[i] {
				t.Errorf("%s: %q, want %d", e, got, tt.want[i])
			}
		}
		if got := entryIn(r, "R-3.1-a").Answers; len(got) > 0 {
			t.Errorf("R-3.1-a: %q", got)
		}
	}
}

// The declarations decide on the manual checks too, once corrected by what the IdP asserted.
func TestManualChecksThatDoNotApply(t *testing.T) {
	a := &Attempt{Scenario: "S-02", Exchanges: []*Exchange{{Request: None, Sent: at(0, 0), Received: at(0, time.Second), Response: assertion(at(0, 0), PHRID), Answers: &Answers{Asked: pw, Completed: pw}}}}
	for _, tt := range []struct {
		d                      Declarations
		attempts               []*Attempt
		anyMFA, phr, generally Outcome // of R-3.1-a, R-3.5-a and R-4.2.5-b
	}{
		{Declarations{General: true, PHR: true}, nil, Manual, Manual, Manual},
		{Declarations{General: true}, nil, Manual, NotApplicable, Manual},
		{Declarations{}, nil, NotApplicable, NotApplicable, Manual},
		{Declarations{}, []*Attempt{a}, Manual, Manual, Manual},
	} {
		r := NewReport(Settings{Declarations: tt.d, Tolerance: time.Minute}, "idp", tt.attempts, start)
		if a, b, c := entryIn(r, "R-3.1-a").Outcome, entryIn(r, "R-3.5-a").Outcome, entryIn(r, "R-4.2.5-b").Outcome; a != tt.anyMFA || b != tt.phr || c != tt.generally {
			t.Errorf("%+v: %s, %s, %s", tt.d, a, b, c)
		}
	}
}

func TestReportExplainsWhatAScenarioLeftOut(t *testing.T) {
	o := assertion(at(0, 0), GeneralID)
	o.IssueInstant = at(0, time.Hour)
	r := reportOf(minute.Declarations, &Attempt{Scenario: "S-03", Exchanges: []*Exchange{{Request: General, Sent: at(0, 0), Received: at(0, time.Second), Response: o, Answers: &Answers{Asked: gen, Completed: gen}}}})
	if !slices.ContainsFunc(entryIn(r, "R-4.2.4-a").Verdicts, func(v Verdict) bool {
		return v.Scenario == "S-03" && v.Outcome == NotJudged && strings.Contains(v.Reason, "clock")
	}) {
		t.Error("S-03 ran, but the report does not say why it did not judge the time")
	}
}

func TestReasonsOfTheAnswerRules(t *testing.T) {
	for want, o := range map[string]*Observation{
		"nothing: the user was left stranded":         nil,
		"an error (" + other + ", )":                  errorWith(GeneralID),
		`Success with ["` + passOnly + `"]`:           assertion(at(0, 0), passOnly),
		`other values asserted: ["` + passOnly + `"]`: assertion(at(0, 0), GeneralID, passOnly),
	} {
		if v := byRule(play(t, "S-03", turn{gen, gen, o, 0, 0}), "X-1"); len(v) != 1 || !strings.HasSuffix(v[0].Reason, want) {
			t.Errorf("%+v, want %q", v, want)
		}
	}
}
