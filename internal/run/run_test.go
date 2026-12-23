package run

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/crewjam/saml/samlsp"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/fakeidp"
	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/sp"
	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/suite"
)

const (
	entity = "https://sp.example.org/sp"
	acs    = "https://sp.example.org/saml/acs"
)

var (
	all    = suite.Declarations{General: true, PHR: true, RememberDevice: true, UserG: true, UserP: true, UserPGeneral: true}
	noPHR  = suite.Declarations{General: true, UserG: true}
	onlyPH = suite.Declarations{PHR: true, UserP: true}
	spPair = sync.OnceValues(func() (*rsa.PrivateKey, *x509.Certificate) { return fakeidp.Pair("sp") })
)

func setup(t *testing.T, d suite.Declarations) (*Run, *fakeidp.IdP) {
	t.Helper()
	clock := fakeidp.NewClock(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
	idp := fakeidp.New(clock, entity, acs)
	idp.NoGeneral, idp.NoPHR = !d.General, !d.PHR
	md, err := samlsp.ParseMetadata(idp.Metadata())
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(acs)
	key, cert := spPair()
	s, err := sp.New(sp.Options{EntityID: entity, ACS: *u, Key: key, Certificate: cert, IdP: md})
	if err != nil {
		t.Fatal(err)
	}
	return New(suite.Settings{Declarations: d, Tolerance: time.Minute}, s, fakeidp.EntityID, clock.Now), idp
}

type tester struct {
	do      [][]suite.Factor              // instead of what the scenario says
	noPause bool                          // ignores the wait of S-09
	early   bool                          // waits before the password instead
	answer  func(i int, a *suite.Answers) // changes the answers
	lose    int                           // the exchange, from 1, whose first response is lost, so that it is restarted
	lost    []suite.Factor                // what is completed in the lost login
}

// drive runs a scenario as the tester would, and returns its part of the report.
func drive(t *testing.T, r *Run, idp *fakeidp.IdP, id string, who tester) suite.ScenarioReport {
	t.Helper()
	a, err := r.Start(id)
	if err != nil {
		t.Fatal(err)
	}
	sc, _ := suite.Find(id).For(r.settings.Declarations)
	for i, step := range sc.Steps {
		idp.Clock.Advance(step.MinWait(r.settings))
		req, err := r.Begin(a.Exchanges[i].ID)
		if err != nil {
			t.Fatal(err)
		}
		do := step.Do
		if who.do != nil {
			do = who.do[i]
		}
		if who.lose == i+1 {
			idp.SignIn(req.Redirect, who.lost, 0)
			idp.Clock.Advance(5 * time.Minute)
			if err := r.Restart(a.Exchanges[i].ID); err != nil {
				t.Fatal(err)
			}
			if req, err = r.Begin(a.Exchanges[i].ID); err != nil {
				t.Fatal(err)
			}
		}
		pause := time.Duration(0)
		if step.Pause && !who.noPause {
			if pause = r.settings.Wait(); who.early {
				idp.PauseFirst, pause = pause, 0
			}
		}
		login, msg, relay := idp.SignIn(req.Redirect, do, pause)
		ans := suite.Answers{Asked: append([]suite.Factor{}, login.Asked...), Completed: login.Completed}
		if step.Pause {
			if ans.Pause = suite.PauseBetween; who.early {
				ans.Pause = suite.PauseElsewhere
			}
		}
		if slices.Contains(ans.Completed, suite.PHRFactor) {
			if ans.Verification = suite.Verified; idp.Touch {
				ans.Verification = suite.NotVerified
			}
		}
		if login.NoResponse {
			no := false
			ans.StillTrying, ans.WayOut = &no, &no
		} else if _, why, err := r.Receive(relay, msg); err != nil {
			t.Fatal(err)
		} else if why != "" {
			yes := true
			ans.StillTrying = &yes
		}
		if who.answer != nil {
			who.answer(i, &ans)
		}
		if ans.Asked == nil {
			continue
		}
		if err := r.Answer(a.Exchanges[i].ID, ans); err != nil {
			t.Fatal(err)
		}
	}
	return scenario(r.Report(), id)
}

func scenario(rep *suite.Report, id string) suite.ScenarioReport {
	return rep.Scenarios[slices.IndexFunc(rep.Scenarios, func(s suite.ScenarioReport) bool { return s.ID == id })]
}

func entryOf(rep *suite.Report, id string) suite.EntryReport {
	return rep.Entries[slices.IndexFunc(rep.Entries, func(e suite.EntryReport) bool { return e.ID == id })]
}

// outcomes keeps the worst outcome of each entry.
func outcomes(s suite.ScenarioReport) map[string]suite.Outcome {
	rank := []suite.Outcome{suite.NotMet, suite.Departs, suite.Met, suite.Recorded}
	out := map[string]suite.Outcome{}
	for _, v := range s.Verdicts {
		if o, ok := out[v.Entry]; !ok || slices.Index(rank, v.Outcome) < slices.Index(rank, o) {
			out[v.Entry] = v.Outcome
		}
	}
	return out
}

// second applies f only to the second exchange.
func second(f func(*fakeidp.Login)) func(*fakeidp.Login) {
	i := 0
	return func(l *fakeidp.Login) {
		if i++; i == 2 {
			f(l)
		}
	}
}

// Against a conforming IdP every scenario settles all it covers, and nothing fails.
func TestConforming(t *testing.T) {
	// What a conforming IdP leaves unsettled in a scenario, because it is the other branch.
	other := map[string][]string{
		"S-10": {"R-4.2.2.1-d", "R-4.2.2.3-a"},
		"S-18": {"R-4.2.2.1-d"},
		"S-19": {"R-4.2.2.2-b", "R-4.2.2.3-a"},
	}
	for _, signResponse := range []bool{false, true} {
		for _, sc := range suite.Scenarios[1:] {
			t.Run(sc.ID, func(t *testing.T) {
				r, idp := setup(t, all)
				idp.SignResponse = signResponse
				idp.Remembered = sc.ID == "S-18" || sc.ID == "S-19"
				s := drive(t, r, idp, sc.ID, tester{})
				got := outcomes(s)
				for e, o := range got {
					if o == suite.NotMet || o == suite.Departs {
						t.Errorf("%s: %s: %+v", e, o, s.Verdicts)
					}
				}
				for _, e := range sc.Covers {
					if _, ok := got[e]; ok == slices.Contains(other[sc.ID], e) {
						t.Errorf("%s: settled is %v; %v", e, ok, s.NotJudged)
					}
				}
			})
		}
	}
}

// With an authenticator that asks for a PIN, fingerprint or face, the password is not needed. One that does not is a single factor.
func TestConformingWithoutPassword(t *testing.T) {
	// The first factor has to be the password, or the user completes a second factor instead.
	password := []string{"S-02", "S-03", "S-04", "S-06", "S-07", "S-09", "S-10", "S-11", "S-12", "S-13", "S-14", "S-17", "S-18", "S-19", "S-20", "S-21"}
	truth, unsaid, unknown := func(int, *suite.Answers) {}, func(_ int, a *suite.Answers) { a.Verification = "" }, func(_ int, a *suite.Answers) { a.Verification = suite.VerificationUnknown }
	for _, sc := range suite.Scenarios[1:] {
		if slices.Contains(password, sc.ID) {
			continue
		}
		do := make([][]suite.Factor, len(sc.Steps))
		for i := range do {
			do[i] = []suite.Factor{suite.PHRFactor}
		}
		for name, answer := range map[string]func(int, *suite.Answers){"yes": truth, "unanswered": unsaid, "unknown": unknown} {
			for _, touches := range []bool{false, true} {
				r, idp := setup(t, all)
				idp.Passwordless, idp.Touch = true, touches
				s := drive(t, r, idp, sc.ID, tester{do: do, answer: answer})
				got := outcomes(s)
				for e, o := range got {
					if o == suite.NotMet || o == suite.Departs {
						t.Errorf("%s, touch %v, %s: %s %s: %+v", sc.ID, touches, name, e, o, s.Verdicts)
					}
				}
				if settled := !touches && name == "yes"; settled != (len(s.NotJudged) == 0) {
					t.Errorf("%s, touch %v, %s: %q", sc.ID, touches, name, s.NotJudged)
				} else if settled {
					for _, e := range sc.Covers {
						if got[e] == "" {
							t.Errorf("%s: %s is not settled", sc.ID, e)
						}
					}
				}
			}
		}
	}
}

// The user did not start with a fresh browser: the password was completed before.
func TestTouchInASessionFromBefore(t *testing.T) {
	for _, id := range []string{"S-08", "S-05", "S-04", "S-07", "S-06", "S-02", "S-15", "S-16"} {
		r, idp := setup(t, all)
		idp.Touch = true
		drive(t, r, idp, "S-02", tester{})
		idp.Clock.Advance(5 * time.Second)
		do := [][]suite.Factor{{suite.PHRFactor}, {suite.PHRFactor}}
		s := drive(t, r, idp, id, tester{do: do})
		for e, o := range outcomes(s) {
			if o == suite.NotMet || o == suite.Departs {
				t.Errorf("%s: %s %s: %+v", id, e, o, s.Verdicts)
			}
		}
	}
}

func TestWholeRunOfConformingIdP(t *testing.T) {
	for name, tt := range map[string]struct {
		d         suite.Declarations
		scenarios int
		na        []string
		notJudged []string
	}{
		"all":      {d: all, scenarios: 20},
		"no PHR":   {d: noPHR, scenarios: 11, na: []string{"R-3.5-a", "R-3.5-b", "R-3.5-c", "R-4.1-c", "R-4.1-d", "R-4.2.2.1-b", "R-4.2.2.1-c", "R-4.2.2.2-a", "R-4.2.3.1-a", "R-4.2.4-b"}},
		"only PHR": {d: onlyPH, scenarios: 13, na: []string{"R-4.2.2.1-a", "R-4.2.4-b"}},
		"no MFA": {scenarios: 5, na: []string{
			"R-3.1-a", "R-3.2-a", "R-3.2-b", "R-3.2-c", "R-3.2-d", "R-3.4-a", "R-3.5-a", "R-3.5-b", "R-3.5-c",
			"R-4.1-a", "R-4.1-b", "R-4.1-c", "R-4.1-d", "R-4.2.2.1-a", "R-4.2.2.1-b", "R-4.2.2.1-c", "R-4.2.2.2-a", "R-4.2.3.1-a", "R-4.2.3.2-a",
			"R-4.2.3.2-b", "R-4.2.3.2-c", "R-4.2.4-a", "R-4.2.4-b", "R-4.2.4-c", "R-4.2.4.1-a", "R-4.2.4.2-a", "R-4.2.4.3-a", "R-4.2.4.4-a", "R-4.2.5-b", "R-4.2.5-c", "R-4.3-a", "R-4.3-c", "R-4.3-e",
		}, notJudged: []string{"R-4.2.5-a", "R-4.3-f"}},
	} {
		t.Run(name, func(t *testing.T) {
			r, idp := setup(t, tt.d)
			ran := 0
			for _, sc := range suite.Scenarios {
				sc, missing := sc.For(tt.d)
				if len(sc.Steps) == 0 || len(missing) > 0 {
					continue
				}
				ran++
				fresh := fakeidp.New(idp.Clock, entity, acs)
				fresh.NoGeneral, fresh.NoPHR = idp.NoGeneral, idp.NoPHR
				fresh.Remembered = sc.ID == "S-18" || sc.ID == "S-19"
				drive(t, r, fresh, sc.ID, tester{})
			}
			rep := r.Report()
			if ran != tt.scenarios {
				t.Errorf("%d scenarios ran, want %d", ran, tt.scenarios)
			}
			if rep.HasNotMet || rep.Summary[suite.Departs] > 0 || len(rep.Warnings) > 0 {
				t.Errorf("failures: %v %v", rep.Summary, rep.Warnings)
			}
			var na, nj []string
			for _, e := range rep.Entries {
				switch e.Outcome {
				case suite.NotApplicable:
					na = append(na, e.ID)
				case suite.NotJudged:
					nj = append(nj, e.ID)
				}
			}
			if !slices.Equal(na, tt.na) || !slices.Equal(nj, tt.notJudged) {
				t.Errorf("not applicable %v\nnot judged %v", na, nj)
			}
			if c := contradicted(rep); len(c) > 0 {
				t.Errorf("nothing speaks against the operator: %v", c)
			}
		})
	}
}

type breach struct {
	name     string
	scenario string
	decide   func(*fakeidp.Login)
	idp      func(*fakeidp.IdP)
	d        *suite.Declarations
	who      tester
	fails    []string // exactly the entries that must fail
	rules    []string // the rules that must have failed
	also     map[string]suite.Outcome
}

// contradicted lists the manual checks where a yes goes against the scenarios.
func contradicted(rep *suite.Report) (out []string) {
	answers := map[string]suite.CheckAnswer{}
	for _, e := range rep.Entries {
		if e.Question != "" {
			answers[e.ID] = suite.CheckAnswer{Reply: suite.ReplyYes}
		}
	}
	rep.Declare(answers)
	for _, e := range rep.Entries {
		if e.Declared != nil && len(e.Declared.ContradictedBy) > 0 {
			out = append(out, e.ID)
		}
	}
	return out
}

func assert(refs ...string) func(*fakeidp.Login) {
	return func(l *fakeidp.Login) { l.Assert(refs...) }
}

func fail(second string) func(*fakeidp.Login) { return func(l *fakeidp.Login) { l.Fail(second) } }

func stranded(l *fakeidp.Login) { l.NoResponse = true }

func later(d time.Duration) func(*fakeidp.Login) {
	return func(l *fakeidp.Login) { l.At(l.IdP.Clock.Now().Add(d)) }
}

func instants(s string) func(*fakeidp.Login) {
	return func(l *fakeidp.Login) {
		for i := range l.Statements {
			l.Statements[i].Instant = s
		}
	}
}

func touch(p *fakeidp.IdP) { p.Passwordless, p.Touch, p.TrustTouch = true, true, true }

var (
	alone  = tester{do: [][]suite.Factor{{suite.PHRFactor}}}
	unsure = tester{do: alone.do, answer: func(_ int, a *suite.Answers) { a.Verification = suite.VerificationUnknown }}
)

func skip(f ...suite.Factor) func(*fakeidp.IdP) { return func(p *fakeidp.IdP) { p.Skip = f } }
func remember(p *fakeidp.IdP)                   { p.Remembered = true }

var (
	g, p        = suite.GeneralID, suite.PHRID
	single      = fakeidp.Single
	authnFailed = "urn:oasis:names:tc:SAML:2.0:status:AuthnFailed"
	times       = []string{"R-4.2.4-a", "R-4.2.4.2-a"}
	codes       = []string{"R-4.2.6-c", "R-4.3-h", "R-4.3-i"}
)

func with(a []string, b ...string) []string { return slices.Concat(a, b) }

var breaches = []breach{
	// Common checks
	{name: "white space in the General identifier", scenario: "S-03", decide: assert("\n " + g + "\n"), fails: []string{"R-4.1-a", "R-4.3-a", "R-4.3-c", "R-4.2.2.1-a"}, rules: []string{"C-1", "X-1"}},
	{name: "slash after the Phishing-Resistant identifier", scenario: "S-08", decide: assert(p + "/"), fails: []string{"R-4.1-c", "R-4.3-a", "R-4.3-c", "R-4.2.2.2-a"}, rules: []string{"C-1", "X-4"}},
	{name: "case of the identifier, no strength requested", scenario: "S-02", decide: assert(strings.ToUpper(g)), fails: []string{"R-4.1-a", "R-4.3-a", "R-4.3-c"}, rules: []string{"C-1"}},
	{name: "no AuthnInstant", scenario: "S-03", decide: instants(""), fails: []string{"R-4.2.4.1-a", "R-4.3-e"}, rules: []string{"C-2"}},
	{name: "malformed AuthnInstant", scenario: "S-05", decide: instants("yesterday"), fails: []string{"R-4.2.4.1-a", "R-4.3-e"}, rules: []string{"C-2"}},
	{name: "AuthnInstant in the future", scenario: "S-05", decide: later(2 * time.Hour), fails: times, rules: []string{"C-3"}},
	{name: "Success without an assertion", scenario: "S-04", decide: func(l *fakeidp.Login) { l.Assert(); l.Second = suite.StatusNoAuthnContext }, fails: []string{"R-4.2.6-b", "R-4.2.2.1-d"}, rules: []string{"C-4", "X-3"}},
	{name: "error with another code", scenario: "S-04", decide: fail(authnFailed), fails: codes, rules: []string{"C-5", "C-6"}},
	{name: "error without a second code", scenario: "S-06", decide: fail(""), fails: codes, rules: []string{"C-5", "C-6"}},
	{name: "Responder alone for a strength it does not offer", scenario: "S-06", d: &noPHR, decide: fail(""), fails: codes, rules: []string{"C-5", "C-6"}, also: map[string]suite.Outcome{"R-4.2.2.2-b": suite.Met}},
	{name: "failed closed without an error", scenario: "S-20", decide: stranded, fails: []string{"R-4.2.2.1-d"}, rules: []string{"X-3"}, also: map[string]suite.Outcome{"R-4.2.2.3-a": suite.Met}},
	{name: "error with another code, both requested", scenario: "S-07", decide: fail(authnFailed), fails: codes, rules: []string{"C-5"}},
	{name: "error with another code, step-up", scenario: "S-13", decide: second(fail(authnFailed)), fails: codes, rules: []string{"C-5"}},
	{name: "vague error, value not of the profile", scenario: "S-21", decide: fail(""), fails: []string{"R-4.2.6-c"}, rules: []string{"C-6"}, also: map[string]suite.Outcome{"R-4.2.6-a": suite.Met}},

	// Answer rules
	{name: "MFA performed, not asserted", scenario: "S-03", decide: assert(single), fails: []string{"R-4.2.2.1-a"}, rules: []string{"X-1"}},
	{name: "MFA performed, error", scenario: "S-03", decide: fail(suite.StatusNoAuthnContext), fails: []string{"R-4.2.2.1-a"}, rules: []string{"X-1"}},
	{name: "General and another value", scenario: "S-03", decide: assert(g, single), fails: []string{"R-4.2.2.1-a"}, rules: []string{"X-1"}},
	{name: "Phishing-Resistant instead of General", scenario: "S-05", decide: assert(p), fails: []string{"R-4.2.2.1-b"}, rules: []string{"X-2"}},
	{name: "General and Phishing-Resistant", scenario: "S-05", decide: assert(g, p), fails: []string{"R-4.2.2.1-c"}, rules: []string{"X-2"}, also: map[string]suite.Outcome{"R-4.2.2.1-b": suite.Met}},
	{name: "single factor asserted instead of an error", scenario: "S-04", decide: assert(single), fails: []string{"R-4.2.2.1-d"}, rules: []string{"X-3"}, also: map[string]suite.Outcome{"R-4.2.2.3-a": suite.Met}},
	{name: "user stranded", scenario: "S-04", decide: stranded, fails: []string{"R-4.2.2.1-d"}, rules: []string{"X-3"}},
	{name: "single factor asserted, both requested", scenario: "S-07", decide: assert(single), fails: []string{"R-4.2.2.1-d"}, rules: []string{"X-3"}},
	{name: "PHR performed, General asserted", scenario: "S-08", decide: assert(g), fails: []string{"R-4.2.2.2-a"}, rules: []string{"X-4"}},
	{name: "PHR and another value", scenario: "S-08", decide: assert(p, g), fails: []string{"R-4.2.2.2-a"}, rules: []string{"X-4"}},
	{name: "PHR requested, General asserted", scenario: "S-06", decide: assert(g), fails: []string{"R-4.2.2.2-b"}, rules: []string{"X-5"}},
	{name: "PHR requested, user stranded", scenario: "S-06", decide: stranded, fails: []string{"R-4.2.2.2-b"}, rules: []string{"X-5"}},

	// Checks of each scenario
	{name: "identifier after a single factor", scenario: "S-02", decide: assert(g), fails: []string{"R-4.2.2.3-a"}, rules: []string{"S-02"}},
	{name: "time before the exchange", scenario: "S-03", decide: later(-time.Hour), fails: times, rules: []string{"S-03"}},
	{name: "identifier without the second factor", scenario: "S-04", decide: assert(g), fails: []string{"R-4.2.2.1-d", "R-4.2.2.3-a"}, rules: []string{"X-3", "S-04"}},
	{name: "false PHR identifier", scenario: "S-06", decide: assert(p), fails: []string{"R-4.2.2.2-b"}, rules: []string{"X-5"}},
	{name: "identifier without the second factor, both requested", scenario: "S-07", decide: assert(p), fails: []string{"R-4.2.2.1-d", "R-4.2.2.3-a"}, rules: []string{"S-07"}},
	{name: "time before the exchange, PHR", scenario: "S-08", decide: later(-time.Hour), fails: times, rules: []string{"S-08"}},
	{name: "time of the second factor", scenario: "S-09", decide: later(0), fails: times, rules: []string{"S-09"}},
	{name: "time of the step-up", scenario: "S-10", decide: second(later(0)), fails: times, rules: []string{"S-10"}},
	{name: "step-up not asked for, identifier asserted", scenario: "S-10", idp: skip(suite.SecondFactor), decide: second(assert(g)), fails: []string{"R-4.2.2.1-d", "R-4.2.2.3-a"}, rules: []string{"X-3", "S-10"}},
	{name: "step-up to PHR not attempted, error", scenario: "S-11", idp: skip(suite.PHRFactor), fails: []string{"R-4.2.3.1-a"}, rules: []string{"S-11"}},
	{name: "step-up to PHR not attempted, false identifier", scenario: "S-12", idp: skip(suite.PHRFactor), decide: second(assert(p)), fails: []string{"R-4.2.3.1-a", "R-4.2.2.2-b"}, rules: []string{"S-12", "X-5"}},
	{name: "step-up to PHR not attempted, S-13", scenario: "S-13", idp: skip(suite.PHRFactor), fails: []string{"R-4.2.3.1-a"}, rules: []string{"S-13"}, also: map[string]suite.Outcome{"R-4.2.2.2-b": suite.Met}},
	{name: "reuse advances the time", scenario: "S-14", decide: second(later(0)), fails: with(times, "R-4.2.3.2-c", "R-4.2.4.4-a"), rules: []string{"S-14"}},
	{name: "reuse asserts another value", scenario: "S-14", decide: second(assert(single)), fails: []string{"R-4.2.3.2-b", "R-4.2.2.1-a"}, rules: []string{"S-14"}},
	{name: "reuse of a PHR session asserts PHR", scenario: "S-15", decide: second(assert(p)), fails: []string{"R-4.2.3.2-b", "R-4.2.2.1-b"}, rules: []string{"S-15"}},
	{name: "reuse of a PHR session advances the time", scenario: "S-15", decide: second(later(0)), fails: with(times, "R-4.2.3.2-c"), rules: []string{"S-15"}},
	{name: "PHR reuse advances the time", scenario: "S-16", decide: second(later(0)), fails: with(times, "R-4.2.4.4-a"), rules: []string{"S-16"}},
	{name: "ForceAuthn ignored", scenario: "S-17", decide: nil, idp: nil, who: tester{answer: func(i int, a *suite.Answers) {
		if i == 1 {
			a.Asked, a.Completed = []suite.Factor{}, nil
		}
	}}, fails: []string{"R-4.2.5-a", "R-4.3-f"}, rules: []string{"S-17"}},
	{name: "ForceAuthn ignored, only PHR", scenario: "S-17", d: &onlyPH, who: tester{answer: func(i int, a *suite.Answers) {
		if i == 1 {
			a.Asked, a.Completed = []suite.Factor{}, nil
		}
	}}, fails: []string{"R-4.2.5-a", "R-4.3-f"}, rules: []string{"S-17"}},
	{name: "remembered device sets the time", scenario: "S-18", idp: remember, decide: second(later(0)), fails: []string{"R-4.2.4-a", "R-4.2.4-b"}, rules: []string{"S-18"}, also: map[string]suite.Outcome{"R-4.2.2.1-a": suite.Met, "R-4.2.2.3-a": suite.Met}},
	{name: "remembered device, another value", scenario: "S-18", idp: remember, decide: second(assert(single)), fails: []string{"R-4.2.2.1-d"}, rules: []string{"S-18"}},
	{name: "remembered device replaces the PHR factor", scenario: "S-19", idp: skip(suite.PHRFactor), decide: assert(p), fails: []string{"R-4.2.2.2-b", "R-4.2.2.3-a"}, rules: []string{"X-5", "S-19"}},
	{name: "fail open", scenario: "S-20", idp: skip(suite.SecondFactor), decide: assert(g), fails: []string{"R-4.2.2.1-d", "R-4.2.2.3-a"}, rules: []string{"X-3", "S-20"}},
	{name: "assertion for a value it does not support", scenario: "S-21", decide: assert(single), fails: []string{"R-4.2.6-a"}, rules: []string{"S-21"}},
	// An authenticator that asks for no PIN, fingerprint or face is a single factor.
	{name: "touch counted as Phishing-Resistant MFA", scenario: "S-08", idp: touch, who: alone, fails: []string{"R-4.2.2.2-b"}, rules: []string{"X-5"}},
	{name: "touch counted as General MFA", scenario: "S-05", idp: touch, who: alone, fails: []string{"R-4.2.2.1-d"}, rules: []string{"X-3"}},
	{name: "touch counted as MFA", scenario: "S-04", idp: touch, who: alone, fails: []string{"R-4.2.2.1-d", "R-4.2.2.3-a"}, rules: []string{"X-3", "S-04"}},
	{name: "touch counted as MFA, no strength requested", scenario: "S-02", idp: touch, who: alone, decide: assert(p), fails: []string{"R-4.2.2.3-a"}, rules: []string{"S-02"}},
	{name: "session of a touch reused as MFA", scenario: "S-10", idp: touch, who: tester{do: [][]suite.Factor{{suite.PHRFactor}, nil}}, fails: []string{"R-4.2.2.1-d", "R-4.2.2.3-a"}, rules: []string{"X-3", "S-10"}},
	{name: "session of a touch reused", scenario: "S-15", idp: touch, who: tester{do: [][]suite.Factor{{suite.PHRFactor}, nil}}, fails: []string{"R-4.2.2.2-b", "R-4.2.2.1-d"}, rules: []string{"X-3", "X-5"}},
	{name: "PIN given, error", scenario: "S-08", idp: func(p *fakeidp.IdP) { p.Passwordless = true }, who: alone, decide: fail(suite.StatusNoAuthnContext), fails: []string{"R-4.2.2.2-a"}, rules: []string{"X-4"}},
	{name: "wrong whatever the authenticator asked for", scenario: "S-08", idp: touch, who: unsure, decide: assert(single), fails: []string{"R-4.2.2.2-b"}, rules: []string{"X-5"}},
	{name: "time from before the exchange, wherever the pause was", scenario: "S-09", who: tester{early: true}, decide: later(-time.Hour), fails: times, rules: []string{"S-09"}},
	{name: "stranded, value not of the profile", scenario: "S-21", decide: stranded, fails: []string{"R-4.2.6-a"}, rules: []string{"S-21"}},
}

func TestBreaches(t *testing.T) {
	failedRules, failedEntries := map[string]bool{}, map[string]bool{}
	for _, b := range breaches {
		t.Run(b.scenario+" "+b.name, func(t *testing.T) {
			d := all
			if b.d != nil {
				d = *b.d
			}
			r, idp := setup(t, d)
			if b.idp != nil {
				b.idp(idp)
			}
			idp.Decide = b.decide
			s := drive(t, r, idp, b.scenario, b.who)
			var fails []string
			got := outcomes(s)
			for e, o := range got {
				if o == suite.NotMet || o == suite.Departs {
					fails = append(fails, e)
					failedEntries[e] = true
				}
			}
			slices.Sort(fails)
			want := slices.Sorted(slices.Values(b.fails))
			if !slices.Equal(fails, want) {
				t.Errorf("failed %v, want %v\n%+v\n%v", fails, want, s.Verdicts, s.NotJudged)
			}
			rules := map[string]bool{}
			for _, v := range s.Verdicts {
				if v.Outcome == suite.NotMet || v.Outcome == suite.Departs {
					rules[v.Rule], failedRules[v.Rule] = true, true
				}
			}
			for _, rule := range b.rules {
				if !rules[rule] {
					t.Errorf("rule %s did not fail", rule)
				}
			}
			for e, o := range b.also {
				if got[e] != o {
					t.Errorf("%s: %q, want %q", e, got[e], o)
				}
			}
		})
	}

	// No check is left without a behaviour that violates it.
	for _, rule := range []string{"C-1", "C-2", "C-3", "C-4", "C-5", "C-6", "X-1", "X-2", "X-3", "X-4", "X-5"} {
		if !failedRules[rule] {
			t.Errorf("no breach of %s", rule)
		}
	}
	for _, sc := range suite.Scenarios[1:] {
		if !failedRules[sc.ID] && sc.ID != "S-05" && sc.ID != "S-06" { // these two only have common checks and answer rules
			t.Errorf("no breach of the checks of %s", sc.ID)
		}
	}
	for _, e := range suite.Catalogue {
		if !e.Manual && e.Level != suite.Info && !failedEntries[e.ID] {
			t.Errorf("no breach of %s", e.ID)
		}
	}
}

// What is allowed, or the catalogue decides not to judge.
func TestAllowed(t *testing.T) {
	for _, tt := range []struct {
		name, scenario string
		decide         func(*fakeidp.Login)
		idp            func(*fakeidp.IdP)
		want           map[string]suite.Outcome
		absent         []string
		note           string
	}{
		{name: "error over a single-factor session (A-8)", scenario: "S-10", idp: skip(suite.SecondFactor), want: map[string]suite.Outcome{"R-4.2.2.1-d": suite.Met}},
		{name: "step-up with all the factors (A-3)", scenario: "S-10", decide: second(func(l *fakeidp.Login) {
			l.Asked = []suite.Factor{suite.Password, suite.SecondFactor}
			l.Completed = l.Asked
			later(0)(l)
		}), want: map[string]suite.Outcome{"R-4.2.4-a": suite.Recorded, "R-4.2.4.2-a": suite.Recorded}},
		{name: "new time after a forced authentication (A-3)", scenario: "S-17", want: map[string]suite.Outcome{"R-4.2.5-a": suite.Met}, note: "is new"},
		{name: "earlier time after a forced authentication (A-3)", scenario: "S-17", idp: func(p *fakeidp.IdP) { p.KeepTimeForced = true }, want: map[string]suite.Outcome{"R-4.2.5-a": suite.Met}, note: "is the earlier one"},
		{name: "remembered device not accepted (A-1)", scenario: "S-18", idp: remember, decide: second(fail(suite.StatusNoAuthnContext)), want: map[string]suite.Outcome{"R-4.2.2.1-d": suite.Met}, absent: []string{"R-4.2.4-b"}},
		{name: "time from an earlier session (A-27)", scenario: "S-18", idp: remember, decide: second(later(-24 * time.Hour)), want: map[string]suite.Outcome{"R-4.2.4-b": suite.Recorded}},
		{name: "second factor asked for on a remembered device", scenario: "S-18", want: map[string]suite.Outcome{"R-4.2.2.1-a": suite.Met}, absent: []string{"R-4.2.4-b", "R-4.2.2.3-a"}},
		{name: "remembered device, error for PHR", scenario: "S-19", idp: skip(suite.PHRFactor), want: map[string]suite.Outcome{"R-4.2.2.2-b": suite.Met, "R-4.2.2.3-a": suite.Met}},
		{name: "session not reused", scenario: "S-14", decide: second(func(l *fakeidp.Login) { l.Asked = []suite.Factor{suite.Password}; l.Completed = l.Asked; later(0)(l) }), want: map[string]suite.Outcome{"R-4.2.3.2-a": suite.Recorded}, absent: []string{"R-4.2.3.2-b", "R-4.2.3.2-c", "R-4.2.4.4-a"}},
		{name: "any value without a requested strength (A-12)", scenario: "S-02", decide: assert("urn:example:other"), want: map[string]suite.Outcome{"R-4.2.2.3-a": suite.Met}},
	} {
		t.Run(tt.scenario+" "+tt.name, func(t *testing.T) {
			r, idp := setup(t, all)
			if tt.idp != nil {
				tt.idp(idp)
			}
			idp.Decide = tt.decide
			s := drive(t, r, idp, tt.scenario, tester{})
			got := outcomes(s)
			for e, o := range got {
				if o == suite.NotMet || o == suite.Departs {
					t.Errorf("%s %s: %+v", e, o, s.Verdicts)
				}
			}
			for e, o := range tt.want {
				if got[e] != o {
					t.Errorf("%s: %q, want %q", e, got[e], o)
				}
			}
			for _, e := range tt.absent {
				if o, ok := got[e]; ok {
					t.Errorf("%s: %q, want no verdict", e, o)
				}
			}
			if !strings.Contains(strings.Join(s.Notes, " "), tt.note) {
				t.Errorf("notes %q", s.Notes)
			}
			if c := contradicted(r.Report()); len(c) > 0 {
				t.Errorf("nothing speaks against the operator: %v", c)
			}
		})
	}
}

// wrap rearranges the message: signed is the genuine assertion, and evil a copy without a signature, with another ID and
// the Phishing-Resistant identifier.
func wrap(f func(signed, evil string) string) func(*fakeidp.IdP) {
	return func(idp *fakeidp.IdP) {
		idp.Tamper = func(s string) string {
			i, k := strings.Index(s, "<saml:Assertion"), strings.Index(s, "</samlp:Response>")
			signed := s[i:k]
			a, b := strings.Index(signed, "<ds:Signature"), strings.Index(signed, "</ds:Signature>")+len("</ds:Signature>")
			evil := signed[:a] + signed[b:]
			evil = strings.Replace(evil, ` ID="a`, ` ID="evil`, 1)
			evil = strings.Replace(evil, g, p, 1)
			return s[:i] + f(signed, evil) + s[k:]
		}
	}
}

// A signed response captured in one exchange is of no use in another.
func TestReplayInAnotherExchange(t *testing.T) {
	r, idp := setup(t, all)
	idp.SignResponse = true
	var ids, urls []string
	for range 2 {
		a, err := r.Start("S-03")
		if err != nil {
			t.Fatal(err)
		}
		req, err := r.Begin(a.Exchanges[0].ID)
		if err != nil {
			t.Fatal(err)
		}
		ids, urls = append(ids, a.Exchanges[0].ID), append(urls, req.Redirect)
	}
	_, msg, _ := idp.SignIn(urls[0], []suite.Factor{suite.Password, suite.SecondFactor}, 0)
	for _, id := range ids {
		if _, _, err := r.Receive(id, msg); err != nil {
			t.Fatal(err)
		}
	}
	first, _, _ := r.Exchange(ids[0])
	replayed, _, _ := r.Exchange(ids[1])
	if first.Response.Refusal != "" || !strings.Contains(replayed.Response.Refusal, "another request") || len(replayed.Response.Statements) > 0 {
		t.Errorf("%q, %q", first.Response.Refusal, replayed.Response.Refusal)
	}
}

func TestReportSaysIfTheErrorIsSigned(t *testing.T) {
	for signed, want := range map[bool]string{true: "from a signed message", false: "from an unsigned message"} {
		r, idp := setup(t, all)
		idp.SignResponse = signed
		s := drive(t, r, idp, "S-04", tester{})
		if !strings.Contains(strings.Join(s.Notes, " "), want) || s.Exchanges[0].Response.Signed != signed {
			t.Errorf("signed %v: %q", signed, s.Notes)
		}
	}
}

func TestNotJudged(t *testing.T) {
	set := func(path, attr, v string) func(*etree.Element) {
		return func(r *etree.Element) { r.FindElement(path).CreateAttr(attr, v) }
	}
	for _, tt := range []struct {
		name     string
		scenario string
		idp      func(*fakeidp.IdP)
		who      tester
		why      string
		verdicts bool // some checks still apply
	}{
		{name: "tampered", idp: func(p *fakeidp.IdP) {
			p.Tamper = func(s string) string { return strings.Replace(s, ">user<", ">other<", 1) }
		}, why: "signature of the assertion"},
		{name: "tampered response", idp: func(p *fakeidp.IdP) {
			p.SignResponse = true
			p.Tamper = func(s string) string { return strings.Replace(s, ">user<", ">other<", 1) }
		}, why: "signature of the Response"},
		{name: "unsigned", idp: func(p *fakeidp.IdP) { p.SignNothing = true }, why: "neither the response nor the assertion is signed"},
		{name: "another audience", idp: func(p *fakeidp.IdP) { p.SPEntity = "https://other.example.org" }, why: "audience"},
		{name: "expired", idp: func(p *fakeidp.IdP) { p.Edit = set(".//Conditions", "NotOnOrAfter", "2020-01-01T00:00:00Z") }, why: "expired"},
		{name: "answer to another request", idp: func(p *fakeidp.IdP) { p.Edit = set(".", "InResponseTo", "id-other") }, why: "another request"},
		{name: "another issuer", idp: func(p *fakeidp.IdP) {
			p.Edit = func(r *etree.Element) { r.FindElement("./Assertion/Issuer").SetText("https://other.example.org") }
		}, why: "not issued by the IdP"},
		{name: "document type", idp: func(p *fakeidp.IdP) {
			p.Tamper = func(s string) string { return `<!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]>` + s }
		}, why: "document type"},
		{name: "unsigned assertion before the signed one", idp: wrap(func(signed, evil string) string { return evil + signed }), why: "neither the response nor the assertion is signed"},
		{name: "unsigned assertion after the signed one", idp: wrap(func(signed, evil string) string { return signed + evil }), why: "neither the response nor the assertion is signed"},
		{name: "signed assertion inside an unsigned one", idp: wrap(func(signed, evil string) string {
			return strings.Replace(evil, "<saml:Subject>", "<saml:Advice>"+signed+"</saml:Advice><saml:Subject>", 1)
		}), why: "neither the response nor the assertion is signed"},
		{name: "signed assertion inside one that borrows its signature", idp: wrap(func(signed, evil string) string {
			sig := signed[strings.Index(signed, "<ds:Signature"):strings.Index(signed, "</ds:Signature>")] + "</ds:Signature>"
			return strings.Replace(evil, "<saml:Subject>", sig+"<saml:Advice>"+signed+"</saml:Advice><saml:Subject>", 1)
		}), why: "signature of the assertion"},
		{name: "signed with a key not in the metadata", idp: func(p *fakeidp.IdP) { p.UseAnotherKey() }, why: "signature of the assertion"},
		{name: "response signed with a key not in the metadata", idp: func(p *fakeidp.IdP) { p.UseAnotherKey(); p.SignResponse = true }, why: "signature of the Response"},
		{name: "assertion for another request in a new response", idp: func(p *fakeidp.IdP) {
			p.Edit = set(".//SubjectConfirmationData", "InResponseTo", "id-other")
		}, why: "for this SP and this request"},
		{name: "another destination", idp: func(p *fakeidp.IdP) { p.Edit = set(".", "Destination", "https://other.example.org/acs") }, why: "Destination"},
		{name: "not XML", idp: func(p *fakeidp.IdP) { p.Tamper = func(string) string { return "hello" } }, why: "malformed XML"},
		{name: "Q-1 not answered", who: tester{answer: func(_ int, a *suite.Answers) { a.Asked = nil }}, why: "Q-1 not answered"},
		{name: "only the password", who: tester{do: [][]suite.Factor{{suite.Password}}}, why: "not what the scenario needs", verdicts: true},
		{name: "MFA although the scenario says not to", scenario: "S-04", who: tester{do: [][]suite.Factor{{suite.Password, suite.SecondFactor}}}, why: "not what the scenario needs", verdicts: true},
		{name: "no pause between factors", scenario: "S-09", who: tester{noPause: true}, why: "did not wait", verdicts: false},
		{name: "pause before the password", scenario: "S-09", who: tester{early: true}, why: "the pause was not between the factors"},
		{name: "nobody said where the pause was", scenario: "S-09", who: tester{early: true, answer: func(_ int, a *suite.Answers) { a.Pause = "" }}, why: "Q-4 not answered"},
		{name: "user still trying", scenario: "S-04", idp: func(p *fakeidp.IdP) { p.Decide = stranded }, who: tester{answer: func(_ int, a *suite.Answers) { yes := true; a.StillTrying = &yes; a.WayOut = nil }}, why: "no response yet"},
		{name: "way back not taken", scenario: "S-04", idp: func(p *fakeidp.IdP) { p.Decide = stranded }, who: tester{answer: func(_ int, a *suite.Answers) { yes := true; a.WayOut = &yes }}, why: "way forward or back"},
		{name: "clock 10 minutes slow", idp: func(p *fakeidp.IdP) { p.Offset = -10 * time.Minute }, why: "clock of the IdP differs by -10m", verdicts: true},
		{name: "clock 10 minutes fast", idp: func(p *fakeidp.IdP) { p.Offset = 10 * time.Minute }, why: "clock of the IdP differs by 10m", verdicts: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r, idp := setup(t, all)
			if tt.idp != nil {
				tt.idp(idp)
			}
			if tt.scenario == "" {
				tt.scenario = "S-03"
			}
			s := drive(t, r, idp, tt.scenario, tt.who)
			if !strings.Contains(strings.Join(s.NotJudged, "; "), tt.why) {
				t.Errorf("reasons %q, want %q", s.NotJudged, tt.why)
			}
			for e, o := range outcomes(s) {
				if o == suite.NotMet || o == suite.Departs || !tt.verdicts && tt.scenario != "S-09" {
					t.Errorf("%s: %s", e, o)
				}
			}
			if got := entryOf(r.Report(), "R-4.2.4-a"); got.Outcome != suite.NotJudged {
				t.Errorf("R-4.2.4-a: %s", got.Outcome)
			}
		})
	}
}

// What was completed in a login whose response was lost still counts for the IdP, but nobody told the suite.
func TestLostLogin(t *testing.T) {
	const restarted = "it was restarted"
	for _, tt := range []struct {
		scenario string
		lose     int
		lost     []suite.Factor
		decide   func(*fakeidp.Login)
		why      string
		want     map[string]suite.Outcome
	}{
		{scenario: "S-10", lose: 2, lost: []suite.Factor{suite.SecondFactor}, why: restarted},
		{scenario: "S-11", lose: 2, lost: []suite.Factor{suite.PHRFactor}, why: restarted},
		{scenario: "S-12", lose: 2, lost: []suite.Factor{suite.PHRFactor}, why: restarted},
		{scenario: "S-14", lose: 2, why: restarted},
		{scenario: "S-03", lose: 1, lost: []suite.Factor{suite.Password}, why: restarted},
		{scenario: "S-08", lose: 1, lost: []suite.Factor{suite.Password}, why: restarted},
		{scenario: "S-04", lose: 1, lost: []suite.Factor{suite.Password, suite.SecondFactor}, why: restarted},
		// The IdP asked again for all that matters.
		{scenario: "S-03", lose: 1, want: map[string]suite.Outcome{"R-4.2.2.1-a": suite.Met, "R-4.2.4-a": suite.Met}},
		{scenario: "S-10", lose: 2, want: map[string]suite.Outcome{"R-4.2.2.1-a": suite.Met, "R-4.2.4-a": suite.Met}},
		{scenario: "S-11", lose: 2, want: map[string]suite.Outcome{"R-4.2.3.1-a": suite.Met, "R-4.2.2.2-a": suite.Met}},
		{scenario: "S-13", lose: 2, want: map[string]suite.Outcome{"R-4.2.3.1-a": suite.Met, "R-4.2.2.2-b": suite.Met}},
		{scenario: "S-11", lose: 2, decide: assert(single), want: map[string]suite.Outcome{"R-4.2.2.2-a": suite.NotMet}},
	} {
		t.Run(fmt.Sprintf("%s %v", tt.scenario, tt.lost), func(t *testing.T) {
			r, idp := setup(t, all)
			idp.Decide = tt.decide
			s := drive(t, r, idp, tt.scenario, tester{lose: tt.lose, lost: tt.lost})
			got := outcomes(s)
			for e, o := range got {
				if (o == suite.NotMet || o == suite.Departs) && tt.want[e] != o {
					t.Errorf("%s: %s: %+v", e, o, s.Verdicts)
				}
			}
			for e, o := range tt.want {
				if got[e] != o {
					t.Errorf("%s: %q, want %q", e, got[e], o)
				}
			}
			if why := strings.Join(s.NotJudged, "; "); !strings.Contains(why, tt.why) || tt.why == "" && why != "" {
				t.Errorf("not judged: %q", why)
			}
		})
	}
}

// Whatever the user completes, whatever login is lost and whatever is left unanswered, a conforming IdP fails nothing.
func TestOperatorMistakesAreNoBreach(t *testing.T) {
	key := []suite.Factor{suite.PHRFactor}
	sets := [][]suite.Factor{nil, {suite.Password}, {suite.SecondFactor}, key, {suite.Password, suite.SecondFactor}, {suite.Password, suite.PHRFactor}, suite.Factors}
	kinds := []func(*fakeidp.IdP){
		func(p *fakeidp.IdP) { p.Passwordless, p.Touch = false, false },
		func(p *fakeidp.IdP) { p.Passwordless, p.Touch = true, false },
		func(p *fakeidp.IdP) { p.Passwordless, p.Touch = true, true },
	}
	answers := map[string]func(int, *suite.Answers){
		"answered": nil,
		"not known": func(_ int, a *suite.Answers) {
			a.Verification, a.Pause = suite.VerificationUnknown, suite.PauseElsewhere
		},
		"no answer": func(_ int, a *suite.Answers) { a.Verification, a.Pause = "", "" },
		"only second": func(i int, a *suite.Answers) {
			a.Pause = ""
			if i == 0 {
				a.Verification = ""
			}
		},
	}
	for _, sc := range suite.Scenarios {
		if len(sc.Steps) == 0 {
			continue
		}
		t.Run(sc.ID, func(t *testing.T) {
			t.Parallel()
			r, idp := setup(t, all)
			for k, kind := range kinds {
				kind(idp)
				firsts := [][]suite.Factor{sc.Steps[0].Do}
				if k > 0 {
					firsts = append(firsts, key)
				}
				if len(sc.Steps) == 1 {
					firsts = [][]suite.Factor{nil}
				}
				for _, first := range firsts {
					for _, last := range sets {
						do := [][]suite.Factor{first, last}[2-len(sc.Steps):]
						for said, answer := range answers {
							if k == 0 && answer != nil && !sc.Steps[0].Pause {
								continue
							}
							logins := len(sc.Steps) + 1
							if answer != nil {
								logins = 1 // none is lost
							}
							for lose := range logins {
								for _, lost := range sets {
									if lose == 0 && len(lost) > 0 {
										continue
									}
									idp.FreshBrowser()
									s := drive(t, r, idp, sc.ID, tester{do: do, lose: lose, lost: lost, answer: answer, early: said == "not known"})
									idp.PauseFirst = 0
									for e, o := range outcomes(s) {
										if o == suite.NotMet || o == suite.Departs {
											t.Errorf("IdP %d, completed %v, %s, lost %d %v: %s %s: %+v", k, do, said, lose, lost, e, o, s.Verdicts)
										}
									}
									if err := r.Reset(); err != nil {
										t.Fatal(err)
									}
								}
							}
						}
					}
				}
			}
		})
	}
}

func TestPrecedenceAndWarnings(t *testing.T) {
	r, idp := setup(t, noPHR)
	drive(t, r, idp, "S-03", tester{})
	if o := entryOf(r.Report(), "R-4.2.2.1-a").Outcome; o != suite.Met {
		t.Fatalf("after S-03: %s", o)
	}
	bad := fakeidp.New(idp.Clock, entity, acs)
	bad.Decide = assert(p)
	drive(t, r, bad, "S-10", tester{})
	rep := r.Report()
	if o := entryOf(rep, "R-4.2.2.1-a").Outcome; o != suite.NotMet || !rep.HasNotMet {
		t.Errorf("a breach in S-10 must prevail over S-03: %s", o)
	}
	if len(rep.Warnings) != 1 || !strings.Contains(rep.Warnings[0], "D-2") {
		t.Errorf("warnings %q", rep.Warnings)
	}
	if o := entryOf(rep, "R-4.2.2.2-a").Outcome; o != suite.NotJudged {
		t.Errorf("the declaration is contradicted, so R-4.2.2.2-a is no longer not applicable: %s", o)
	}

	good := fakeidp.New(idp.Clock, entity, acs)
	drive(t, r, good, "S-10", tester{})
	rep = r.Report()
	if rep.HasNotMet || scenario(rep, "S-10").Attempts != 2 {
		t.Errorf("only the last attempt counts: %v", rep.Summary)
	}
}

func TestRememberedDeviceConforms(t *testing.T) {
	r, idp := setup(t, all)
	drive(t, r, idp, "S-03", tester{})
	device := fakeidp.New(idp.Clock, entity, acs)
	device.Remembered = true
	drive(t, r, device, "S-18", tester{})
	rep := r.Report()
	for _, id := range []string{"R-4.2.2.1-a", "R-4.2.2.3-a"} {
		if o := entryOf(rep, id).Outcome; o != suite.Met {
			t.Errorf("%s: %s", id, o)
		}
	}
	if !slices.ContainsFunc(scenario(rep, "S-18").Verdicts, func(v suite.Verdict) bool { return strings.Contains(v.Reason, "remembered device") }) {
		t.Error("the report does not say that the second factor was skipped")
	}
}

func TestOrderOfExchanges(t *testing.T) {
	r, idp := setup(t, all)
	a, err := r.Start("S-14")
	if err != nil {
		t.Fatal(err)
	}
	x1, x2 := a.Exchanges[0].ID, a.Exchanges[1].ID
	if err := r.Answer(x1, suite.Answers{Asked: []suite.Factor{}}); !errors.Is(err, ErrState) {
		t.Errorf("answer before the exchange: %v", err)
	}
	if _, err := r.Begin(x2); !errors.Is(err, ErrState) {
		t.Errorf("second before the first: %v", err)
	}
	if _, _, err := r.Receive(x1, ""); !errors.Is(err, ErrState) {
		t.Errorf("response to a request not sent: %v", err)
	}
	old, err := r.Begin(x1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Begin(x1); !errors.Is(err, ErrState) { // the tester reloads, or the browser fetches it ahead
		t.Fatalf("repeat: %v", err)
	}
	if x, _, _ := r.Exchange(x1); x.RequestID != old.ID {
		t.Error("a reload changed the request")
	}
	if err := r.Restart(x1); err != nil {
		t.Fatal(err)
	}
	if x, _, _ := r.Exchange(x1); !x.Sent.IsZero() || x.RequestID != "" {
		t.Errorf("restarted: %+v", x)
	}
	req, err := r.Begin(x1)
	if err != nil || req.ID == old.ID {
		t.Fatalf("after a restart: %v", err)
	}
	_, msg, relay := idp.SignIn(req.Redirect, []suite.Factor{suite.Password, suite.SecondFactor}, 0)
	if _, _, err := r.Receive("nonsense", msg); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown RelayState: %v", err)
	}
	if _, _, err := r.Receive(relay, msg); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.Receive(relay, msg); !errors.Is(err, ErrState) {
		t.Errorf("replay: %v", err)
	}
	if err := r.Restart(x1); !errors.Is(err, ErrState) {
		t.Errorf("restart of a finished exchange: %v", err)
	}
	if err := r.Restart(x2); !errors.Is(err, ErrState) {
		t.Errorf("restart of an exchange not started: %v", err)
	}
	if err := r.Restart("nonsense"); !errors.Is(err, ErrNotFound) {
		t.Errorf("restart of nothing: %v", err)
	}
	var wait *WaitError
	if _, err := r.Begin(x2); !errors.As(err, &wait) {
		t.Errorf("second without waiting: %v", err)
	}
	idp.Clock.Advance(10 * time.Second)
	if _, err := r.Begin(x2); err != nil {
		t.Error(err)
	}
	if err := r.Answer(x2, suite.Answers{Asked: []suite.Factor{}}); !errors.Is(err, ErrInput) {
		t.Errorf("no response and Q-2 not answered: %v", err)
	}
	for _, bad := range []suite.Answers{{}, {Asked: []suite.Factor{}, Verification: "maybe"}, {Asked: []suite.Factor{}, Pause: "later"}, {Asked: []suite.Factor{"magic"}}, {Asked: []suite.Factor{}, Completed: []suite.Factor{suite.Password}}} {
		if err := r.Answer(x1, bad); !errors.Is(err, ErrInput) {
			t.Errorf("%+v: %v", bad, err)
		}
	}
	if _, err := r.Start("S-99"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown scenario: %v", err)
	}
	if _, err := r.Start("S-01"); !errors.Is(err, ErrState) {
		t.Errorf("S-01 has no exchange: %v", err)
	}
}

func TestManualEvidence(t *testing.T) {
	r, idp := setup(t, all)
	drive(t, r, idp, "S-17", tester{})
	rep := r.Report()
	for _, e := range []string{"R-4.1-b", "R-4.2.5-b", "R-4.2.5-c"} {
		if x := entryOf(rep, e); x.Outcome != suite.Manual || len(x.Answers) == 0 {
			t.Errorf("%s: %+v", e, x)
		}
	}
	if n := slices.Sorted(maps.Values(rep.Summary)); len(n) == 0 {
		t.Error("empty summary")
	}
}

// begin starts the first exchange of a scenario.
func begin(t *testing.T, r *Run, id string) (first, next, redirect string) {
	t.Helper()
	a, err := r.Start(id)
	if err != nil {
		t.Fatal(err)
	}
	req, err := r.Begin(a.Exchanges[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Exchanges) > 1 {
		next = a.Exchanges[1].ID
	}
	return a.Exchanges[0].ID, next, req.Redirect
}

func TestRefusedMessageDoesNotEndTheExchange(t *testing.T) {
	r, idp := setup(t, all)
	id, next, redirect := begin(t, r, "S-14")
	if _, why, err := r.Receive(id, "bm8="); err != nil || why == "" {
		t.Fatalf("%q %v", why, err)
	}
	if x, _, _ := r.Exchange(id); x.Finished() || x.Response == nil {
		t.Errorf("%+v", x)
	}
	if s := scenario(r.Report(), "S-14"); !strings.Contains(strings.Join(s.NotJudged, " "), "response refused") {
		t.Errorf("%q", s.NotJudged)
	}
	idp.Clock.Advance(time.Hour)
	if _, err := r.Begin(next); !errors.Is(err, ErrState) {
		t.Errorf("the next exchange cannot begin after a refused message: %v", err)
	}
	_, msg, _ := idp.SignIn(redirect, []suite.Factor{suite.Password, suite.SecondFactor}, 0)
	if _, why, err := r.Receive(id, msg); err != nil || why != "" {
		t.Fatalf("%q %v", why, err)
	}
	if x, _, _ := r.Exchange(id); !x.Answered() || len(x.Response.Statements) != 1 {
		t.Errorf("%+v", x)
	}
	if _, _, err := r.Receive(id, "bm8="); !errors.Is(err, ErrState) {
		t.Errorf("a message after the response: %v", err)
	}
}

// A refused message is no response: Q-2 is due, early answers are not final and the exchange can be abandoned.
func TestAnswersAfterARefusedMessage(t *testing.T) {
	yes, no := true, false
	pw := []suite.Factor{suite.Password}
	refused := func(scenario string) (r *Run, idp *fakeidp.IdP, id, redirect string) {
		r, idp = setup(t, all)
		id, _, redirect = begin(t, r, scenario)
		if _, why, err := r.Receive(id, "bm8="); err != nil || why == "" {
			t.Fatalf("%q %v", why, err)
		}
		return r, idp, id, redirect
	}

	r, idp, id, redirect := refused("S-03")
	if err := r.Answer(id, suite.Answers{Asked: pw, Completed: pw}); !errors.Is(err, ErrInput) {
		t.Errorf("Q-2 not answered: %v", err)
	}
	if err := r.Answer(id, suite.Answers{Asked: pw, Completed: pw, StillTrying: &yes}); err != nil {
		t.Fatal(err)
	}
	_, msg, _ := idp.SignIn(redirect, []suite.Factor{suite.Password, suite.SecondFactor}, 0)
	if _, why, err := r.Receive(id, msg); err != nil || why != "" {
		t.Fatalf("%q %v", why, err)
	}
	if s := scenario(r.Report(), "S-03"); len(s.Verdicts) > 0 || !strings.Contains(strings.Join(s.NotJudged, " "), "confirm or correct") {
		t.Errorf("early answers: %+v", s)
	}

	// An earlier version of the suite saved them without Q-2.
	r, idp, id, redirect = refused("S-03")
	r.attempts[0].Exchanges[0].Answers = &suite.Answers{Asked: pw, Completed: pw}
	_, msg, _ = idp.SignIn(redirect, []suite.Factor{suite.Password, suite.SecondFactor}, 0)
	if _, why, err := r.Receive(id, msg); err != nil || why != "" {
		t.Fatalf("%q %v", why, err)
	}
	if s := scenario(r.Report(), "S-03"); len(s.Verdicts) > 0 {
		t.Errorf("early answers in an old file: %+v", s)
	}

	r, _, id, _ = refused("S-04")
	if err := r.Answer(id, suite.Answers{Asked: pw, Completed: pw, StillTrying: &no, WayOut: &no}); err != nil {
		t.Fatal(err)
	}
	s := scenario(r.Report(), "S-04")
	if x, _, _ := r.Exchange(id); !x.Finished() || outcomes(s)["R-4.2.2.1-d"] != suite.NotMet || len(s.NotJudged) > 0 {
		t.Errorf("stranded: %+v", s)
	}
	if x := s.Exchanges[0]; x.Response == nil || x.Response.Refusal == "" || !strings.Contains(strings.Join(s.Notes, " "), "refused") {
		t.Errorf("the refused message is evidence too: %+v %q", x, s.Notes)
	}
}

// The answer to a request that was restarted is refused, and the new one still works.
func TestLateAnswerAfterRestart(t *testing.T) {
	r, idp := setup(t, all)
	id, _, redirect := begin(t, r, "S-03")
	_, old, _ := idp.SignIn(redirect, []suite.Factor{suite.Password, suite.SecondFactor}, 0)
	if err := r.Restart(id); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.Receive(id, old); !errors.Is(err, ErrState) {
		t.Errorf("before the new request: %v", err)
	}
	req, err := r.Begin(id)
	if err != nil {
		t.Fatal(err)
	}
	if _, why, err := r.Receive(id, old); err != nil || !strings.Contains(why, "another request") {
		t.Errorf("%q %v", why, err)
	}
	_, msg, _ := idp.SignIn(req.Redirect, []suite.Factor{suite.Password, suite.SecondFactor}, 0)
	if _, why, err := r.Receive(id, msg); err != nil || why != "" {
		t.Errorf("%q %v", why, err)
	}
}

// A message that takes long to read blocks nobody, and what changed meanwhile prevails.
func TestReadingDoesNotBlock(t *testing.T) {
	r, _ := setup(t, all)
	id, _, _ := begin(t, r, "S-03")
	reading, goOn := make(chan struct{}), make(chan struct{})
	r.read = func(string, string, time.Time) *suite.Observation {
		close(reading)
		<-goOn
		return &suite.Observation{}
	}
	done := make(chan error)
	go func() {
		_, _, err := r.Receive(id, "")
		done <- err
	}()
	<-reading
	free := make(chan error)
	go func() {
		r.Report()
		free <- r.Restart(id)
	}()
	select {
	case err := <-free:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the run is blocked while a message is read")
	}
	close(goOn)
	if err := <-done; !errors.Is(err, ErrState) {
		t.Errorf("an answer read after a restart: %v", err)
	}
	if x, _, _ := r.Exchange(id); x.Response != nil {
		t.Error("the answer was recorded")
	}
}

// The status of an unsigned message decides nothing unless it names its issuer and the request.
func TestAnonymousMessageDecidesNothing(t *testing.T) {
	for _, code := range []string{suite.StatusSuccess, "urn:oasis:names:tc:SAML:2.0:status:Responder"} {
		r, _ := setup(t, all)
		id, _, _ := begin(t, r, "S-04")
		msg := `<p:Response xmlns:p="urn:oasis:names:tc:SAML:2.0:protocol" Version="2.0"><p:Status><p:StatusCode Value="` + code + `"><p:StatusCode Value="` + suite.StatusNoAuthnContext + `"/></p:StatusCode></p:Status></p:Response>`
		if _, _, err := r.Receive(id, base64.StdEncoding.EncodeToString([]byte(msg))); err != nil {
			t.Fatal(err)
		}
		yes := true
		if err := r.Answer(id, suite.Answers{Asked: []suite.Factor{suite.Password}, Completed: []suite.Factor{suite.Password}, StillTrying: &yes}); err != nil {
			t.Fatal(err)
		}
		if s := scenario(r.Report(), "S-04"); len(s.Verdicts) > 0 || len(s.NotJudged) == 0 {
			t.Errorf("%s: %+v", code, s.Verdicts)
		}
	}
}

// The IdP remembers devices, but asks for the second factor when General MFA is requested.
func TestDeclarationOfRememberedDeviceThatDoesNotHold(t *testing.T) {
	for _, holds := range []bool{true, false} {
		r, idp := setup(t, all)
		idp.Remembered = holds
		drive(t, r, idp, "S-18", tester{})
		rep := r.Report()
		if warned := strings.Contains(strings.Join(rep.Warnings, " "), "D-3 did not hold"); warned == holds {
			t.Errorf("holds %v: warnings %q", holds, rep.Warnings)
		}
		if o := entryOf(rep, "R-4.2.4-b").Outcome; (o == suite.NotJudged) == holds {
			t.Errorf("holds %v: %s", holds, o)
		}
	}
	d := all
	d.RememberDevice = false
	r, idp := setup(t, d)
	drive(t, r, idp, "S-19", tester{}) // does not need D-3
	if o := entryOf(r.Report(), "R-4.2.4-b").Outcome; o != suite.NotApplicable {
		t.Errorf("without D-3: %s", o)
	}
}

func TestChoiceChangesNoVerdict(t *testing.T) {
	judge := func(choice bool) suite.ScenarioReport {
		r, idp := setup(t, all)
		return drive(t, r, idp, "S-11", tester{answer: func(i int, a *suite.Answers) {
			if i == 1 {
				a.Asked, a.Choice = []suite.Factor{suite.SecondFactor, suite.PHRFactor}, choice
			}
		}})
	}
	with, without := judge(true), judge(false)
	if !slices.Equal(with.Verdicts, without.Verdicts) || len(with.Verdicts) == 0 {
		t.Errorf("%+v\n%+v", with.Verdicts, without.Verdicts)
	}
	if !strings.Contains(strings.Join(with.Notes, " "), "choose among") || strings.Contains(strings.Join(without.Notes, " "), "choose among") {
		t.Errorf("%q %q", with.Notes, without.Notes)
	}
	r, _ := setup(t, all)
	id, _, _ := begin(t, r, "S-04")
	stop := false
	if err := r.Answer(id, suite.Answers{Asked: []suite.Factor{suite.Password}, Choice: true, StillTrying: &stop, WayOut: &stop}); !errors.Is(err, ErrInput) {
		t.Errorf("a choice of one: %v", err)
	}
}

func TestReset(t *testing.T) {
	r, idp := setup(t, all)
	drive(t, r, idp, "S-03", tester{})
	id, _, redirect := begin(t, r, "S-03")
	if err := r.Reset(); err != nil {
		t.Fatal(err)
	}
	if s := scenario(r.Report(), "S-03"); s.Attempts != 0 || len(s.Verdicts) > 0 {
		t.Errorf("%+v", s)
	}
	_, msg, _ := idp.SignIn(redirect, []suite.Factor{suite.Password, suite.SecondFactor}, 0)
	if _, _, err := r.Receive(id, msg); !errors.Is(err, ErrNotFound) {
		t.Errorf("a response from before the reset: %v", err)
	}
}
