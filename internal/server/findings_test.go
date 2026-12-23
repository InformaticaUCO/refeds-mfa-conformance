package server

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/suite"
)

const passwordClass = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"

var (
	everything = suite.Declarations{General: true, PHR: true, RememberDevice: true, UserG: true, UserP: true, UserPGeneral: true}
	day        = time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	pw         = []suite.Factor{suite.Password}
	second     = []suite.Factor{suite.SecondFactor}
	key        = []suite.Factor{suite.PHRFactor}
	gen        = []suite.Factor{suite.Password, suite.SecondFactor}
	res        = []suite.Factor{suite.Password, suite.PHRFactor}
)

type turn struct {
	asked, done []suite.Factor
	o           *suite.Observation // nil: the user was left stranded
}

// began is when exchange n starts, from 0. Each lasts 5 minutes, enough for the pause of S-09.
func began(n int) time.Time { return day.Add(time.Duration(n) * 10 * time.Minute) }

func asserts(t time.Time, refs ...string) *suite.Observation {
	o := &suite.Observation{Signed: true, Status: suite.StatusSuccess, Assertions: 1}
	for _, r := range refs {
		o.Statements = append(o.Statements, suite.Statement{ClassRefs: []string{r}, AuthnInstant: t.Format(time.RFC3339), Instant: &t})
	}
	return o
}

func fails(second string) *suite.Observation {
	return &suite.Observation{Signed: true, Status: "urn:oasis:names:tc:SAML:2.0:status:Responder", SecondStatus: second}
}

func attemptOf(sc *suite.Scenario, turns ...turn) *suite.Attempt {
	a := &suite.Attempt{Scenario: sc.ID}
	for i, u := range turns {
		x := &suite.Exchange{Request: sc.Steps[i].Request, ForceAuthn: sc.Steps[i].ForceAuthn, Sent: began(i), Answers: &suite.Answers{Asked: append([]suite.Factor{}, u.asked...), Completed: u.done}}
		if u.o == nil {
			no := false
			x.Answers.StillTrying, x.Answers.WayOut = &no, &no
		} else {
			o := *u.o
			x.Received = began(i).Add(5 * time.Minute)
			o.IssueInstant = x.Received
			x.Response = &o
		}
		a.Exchanges = append(a.Exchanges, x)
	}
	return a
}

func judged(d suite.Declarations, as ...*suite.Attempt) *suite.Report {
	return suite.NewReport(suite.Settings{Declarations: d, Tolerance: time.Minute}, "https://idp.example.org/idp", as, day)
}

func played(id string, turns ...turn) *suite.Attempt { return attemptOf(suite.Find(id), turns...) }

func kinds(fs []finding) (out []string) {
	for _, f := range fs {
		out = append(out, f.Kind)
	}
	return out
}

func TestOneMistakeIsOneFinding(t *testing.T) {
	soon := began(0).Add(5 * time.Second)
	claim := turn{gen, pw, asserts(soon, suite.GeneralID)}
	r := judged(everything, played("S-04", claim), played("S-07", claim), played("S-20", claim),
		played("S-06", turn{gen, gen, asserts(soon, suite.GeneralID)}),
		played("S-13", turn{pw, pw, asserts(soon, passwordClass)}, turn{key, nil, asserts(soon, suite.GeneralID)}))
	fs := newFindings(r)
	if got := kinds(fs); !slices.Equal(got, []string{"false-general", "downgrade-phr"}) {
		t.Fatal(got)
	}
	f := fs[0]
	if !slices.Equal(f.Scenarios, []string{"S-04", "S-07", "S-13", "S-20"}) || !slices.Equal(f.Entries, []string{"R-4.2.2.1-d", "R-4.2.2.2-b", "R-4.2.2.3-a"}) || len(f.Verdicts) != 7 || len(f.Rows) != 4 {
		t.Errorf("%+v", f)
	}
}

func TestKinds(t *testing.T) {
	first := began(0).Add(5 * time.Second)
	general, phr, single := asserts(first, suite.GeneralID), asserts(first, suite.PHRID), asserts(first, passwordClass)
	signIn := turn{pw, pw, single}
	for _, c := range []struct {
		name, scenario string
		turns          []turn
		want           []string
	}{
		{"General claimed when nothing was requested", "S-02", []turn{{pw, pw, general}}, []string{"false-general"}},
		{"Phishing-Resistant claimed after General", "S-03", []turn{{gen, gen, phr}}, []string{"false-phr"}},
		{"Phishing-Resistant claimed after General, next to General", "S-03", []turn{{gen, gen, asserts(first, suite.GeneralID, suite.PHRID)}}, []string{"false-phr"}},
		{"misspelt", "S-03", []turn{{gen, gen, asserts(first, suite.GeneralID+"/")}}, []string{"misspelt-general"}},
		{"misspelt next to another value", "S-03", []turn{{gen, gen, asserts(first, suite.GeneralID+"/", passwordClass)}}, []string{"missing-general", "misspelt-general"}},
		{"error although performed", "S-03", []turn{{gen, gen, fails("")}}, []string{"error-general"}},
		{"the other strength", "S-05", []turn{{res, res, phr}}, []string{"phr-for-general"}},
		{"the other strength as well", "S-05", []turn{{res, res, asserts(first, suite.GeneralID, suite.PHRID)}}, []string{"extra-phr"}},
		{"another value as well", "S-08", []turn{{res, res, asserts(first, suite.PHRID, passwordClass)}}, []string{"extra-other"}},
		{"password login", "S-04", []turn{{gen, pw, single}}, []string{"downgrade-general"}},
		{"stranded", "S-04", []turn{{gen, pw, nil}}, []string{"stranded"}},
		{"empty", "S-04", []turn{{gen, pw, &suite.Observation{Signed: true, Status: suite.StatusSuccess}}}, []string{"empty"}},
		{"code missing", "S-04", []turn{{gen, pw, fails("")}}, []string{"code"}},
		{"code missing, unknown strength", "S-21", []turn{{pw, pw, fails("")}}, []string{"code-unknown"}},
		{"step-up from the session, claimed", "S-11", []turn{signIn, {nil, nil, phr}}, []string{"stepup-claimed"}},
		{"no step-up, error", "S-11", []turn{signIn, {nil, nil, fails(suite.StatusNoAuthnContext)}}, []string{"stepup"}},
		{"remembered device for Phishing-Resistant", "S-19", []turn{{pw, pw, phr}}, []string{"remembered-phr"}},
		{"time in the future is one problem", "S-03", []turn{{gen, gen, asserts(first.Add(time.Hour), suite.GeneralID)}}, []string{"time-future"}},
		{"time before the login", "S-03", []turn{{gen, gen, asserts(first.Add(-time.Hour), suite.GeneralID)}}, []string{"time-early"}},
		{"time moves", "S-14", []turn{{gen, gen, general}, {nil, nil, asserts(began(1), suite.GeneralID)}}, []string{"time-reuse"}},
		{"time of a remembered device", "S-18", []turn{signIn, {nil, nil, asserts(began(1), suite.GeneralID)}}, []string{"time-remembered"}},
		{"forced authentication ignored", "S-17", []turn{{gen, gen, general}, {nil, nil, general}}, []string{"forced"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := kinds(newFindings(judged(everything, played(c.scenario, c.turns...)))); !slices.Equal(got, c.want) {
				t.Errorf("%q", got)
			}
		})
	}
}

// changes of an attempt that a turn does not tell. Each says if it makes sense.
var changes = []func([]*suite.Exchange) bool{
	func([]*suite.Exchange) bool { return true },
	func(xs []*suite.Exchange) bool { xs[0].Restarted = true; return true },
	func(xs []*suite.Exchange) bool { xs[len(xs)-1].Restarted = true; return len(xs) > 1 },
	chosen,
	stopped,
	twoTimes,
	usedAs(suite.Verified),
	usedAs(suite.NotVerified),
	pausedBetween,
}

// usedAs answers Q-3 in every exchange where it may matter.
func usedAs(v suite.Verification) func([]*suite.Exchange) bool {
	return func(xs []*suite.Exchange) (ok bool) {
		for _, x := range xs {
			if slices.Contains(x.Answers.Completed, suite.PHRFactor) && !slices.Contains(x.Answers.Completed, suite.Password) {
				x.Answers.Verification, ok = v, true
			}
		}
		return ok
	}
}

func pausedBetween(xs []*suite.Exchange) bool {
	x := xs[0]
	x.Answers.Pause = suite.PauseBetween
	return len(xs) == 1 && x.Request == suite.General && slices.Equal(x.Answers.Completed, gen)
}

func chosen(xs []*suite.Exchange) bool {
	a := xs[len(xs)-1].Answers
	a.Choice = true
	return len(a.Asked) > 1
}

// stopped says that the user gave up after a refused message.
func stopped(xs []*suite.Exchange) bool {
	x, no := xs[len(xs)-1], false
	x.Answers.StillTrying, x.Answers.WayOut = &no, &no
	return x.Response != nil && x.Response.Refusal != ""
}

// twoTimes repeats the first statement with the time when the first exchange began.
func twoTimes(xs []*suite.Exchange) bool {
	o, t := xs[len(xs)-1].Response, began(0)
	if o == nil || len(o.Statements) == 0 {
		return false
	}
	s := o.Statements[0]
	s.AuthnInstant, s.Instant = t.Format(time.RFC3339), &t
	o.Statements = append([]suite.Statement{s}, o.Statements...)
	return true
}

func TestKindsOfUnusualAttempts(t *testing.T) {
	first := began(0).Add(5 * time.Second)
	early := asserts(first.Add(-time.Hour), suite.GeneralID)
	general, phr, single := asserts(first, suite.GeneralID), asserts(first, suite.PHRID), asserts(first, passwordClass)
	signIn, refused := turn{pw, pw, single}, &suite.Observation{Refusal: "wrong audience"}
	for _, c := range []struct {
		name, scenario string
		change         func([]*suite.Exchange) bool
		turns          []turn
		want           []string
	}{
		{"one time of two is early", "S-03", twoTimes, []turn{{gen, gen, early}}, []string{"time-early"}},
		{"stranded after a refused message", "S-04", stopped, []turn{{gen, pw, refused}}, []string{"stranded"}},
		{"stranded after a refused message, MFA completed", "S-03", stopped, []turn{{gen, gen, refused}}, []string{"stranded-done"}},
		{"second factor declined on a remembered device", "S-18", changes[0], []turn{signIn, {second, nil, general}}, []string{"false-general"}},
		{"password chosen on a remembered device", "S-18", chosen, []turn{signIn, {res, pw, single}}, []string{"downgrade-general"}},
		{"password chosen, the device replaces the authenticator", "S-19", chosen, []turn{{res, pw, phr}}, []string{"remembered-phr"}},
		{"time of the second factor", "S-09", pausedBetween, []turn{{gen, gen, asserts(began(0).Add(5*time.Minute), suite.GeneralID)}}, []string{"time-later"}},
		{"time of the second factor, or the pause was before the first", "S-09", changes[0], []turn{{gen, gen, asserts(began(0).Add(5*time.Minute), suite.GeneralID)}}, nil},
		{"touch claimed as Phishing-Resistant", "S-08", usedAs(suite.NotVerified), []turn{{key, key, phr}}, []string{"false-phr"}},
		{"touch claimed as General", "S-05", usedAs(suite.NotVerified), []turn{{key, key, general}}, []string{"false-general"}},
		{"touch, and the password login goes on", "S-08", usedAs(suite.NotVerified), []turn{{key, key, single}}, []string{"downgrade-phr"}},
		{"PIN given, not claimed", "S-08", usedAs(suite.Verified), []turn{{key, key, single}}, []string{"missing-phr"}},
		{"wrong whatever the authenticator asked for", "S-08", changes[0], []turn{{key, key, single}}, []string{"either"}},
		{"stranded whatever the authenticator asked for", "S-08", changes[0], []turn{{key, key, nil}}, []string{"either"}},
		{"empty whatever the authenticator asked for", "S-08", changes[0], []turn{{key, key, &suite.Observation{Signed: true, Status: suite.StatusSuccess}}}, []string{"empty"}},
		{"right or not, it depends", "S-08", changes[0], []turn{{key, key, phr}}, nil},
		{"restarted", "S-11", changes[2], []turn{signIn, {nil, nil, phr}}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := played(c.scenario, c.turns...)
			c.change(a.Exchanges)
			fs := newFindings(judged(everything, a))
			if got := kinds(fs); !slices.Equal(got, c.want) {
				t.Fatalf("%q", got)
			}
			if c.scenario == "S-03" && c.want[0] == "time-early" && !strings.Contains(fs[0].Rows[0].Note, "before the login") {
				t.Errorf("the note is about the right time: %q", fs[0].Rows[0].Note)
			}
			if c.scenario == "S-04" && !strings.Contains(fs[0].Rows[0].Answer, "wrong audience") {
				t.Errorf("the refused message is missing: %q", fs[0].Rows[0].Answer)
			}
			if c.scenario == "S-18" && c.want[0] == "downgrade-general" && strings.Contains(fs[0].Look, "did not complete") {
				t.Errorf("an unused alternative is not a missing factor: %q", fs[0].Look)
			}
		})
	}
}

// eachCase plays every scenario with many combinations of what was asked for, completed and answered.
func eachCase(f func(*suite.Report)) {
	combinations := []turn{{nil, nil, nil}, {suite.Factors, pw, nil}, {pw, pw, nil}, {pw, nil, nil}, {gen, pw, nil}, {gen, gen, nil}, {second, second, nil}, {second, nil, nil}, {res, pw, nil}, {res, res, nil}, {key, key, nil}, {key, nil, nil}, {suite.Factors[1:], suite.Factors[1:], nil}}
	answers := func(n int) []*suite.Observation {
		at := began(n).Add(5 * time.Second)
		withError := *asserts(at, suite.GeneralID)
		withError.Status = "urn:oasis:names:tc:SAML:2.0:status:Responder"
		absent, unreadable, slow := asserts(at, suite.GeneralID), asserts(at, suite.PHRID), asserts(at, suite.GeneralID)
		absent.Statements[0].AuthnInstant, absent.Statements[0].Instant = "", nil
		unreadable.Statements[0].AuthnInstant, unreadable.Statements[0].Instant = "yesterday", nil
		slow.Notes = []string{"a note"}
		out := []*suite.Observation{nil, fails(suite.StatusNoAuthnContext), fails(""), {Status: suite.StatusSuccess}, {Refusal: "invalid signature"}, &withError, absent, unreadable, slow}
		for _, refs := range [][]string{{suite.GeneralID}, {suite.PHRID}, {suite.GeneralID, suite.PHRID}, {passwordClass}, {suite.GeneralID, passwordClass}, {suite.PHRID, passwordClass}, {suite.GeneralID + "/"}, {suite.PHRID + " "}} {
			for _, t := range []time.Time{at, began(n).Add(5 * time.Minute), at.Add(time.Hour), at.Add(-time.Hour), began(0).Add(5 * time.Second)} {
				out = append(out, asserts(t, refs...))
			}
		}
		return out
	}
	opening := []turn{}
	for _, c := range []turn{{pw, pw, nil}, {gen, gen, nil}, {res, res, nil}, {gen, pw, nil}} {
		for _, o := range []*suite.Observation{asserts(began(0).Add(5*time.Second), suite.GeneralID), asserts(began(0).Add(5*time.Second), suite.PHRID), asserts(began(0).Add(5*time.Second), passwordClass), asserts(began(0).Add(time.Hour), suite.GeneralID), fails("")} {
			opening = append(opening, turn{c.asked, c.done, o})
		}
	}
	phrOnly := suite.Declarations{PHR: true, UserP: true}
	for _, sc := range suite.Scenarios {
		for _, d := range []suite.Declarations{everything, phrOnly} {
			sc, missing := sc.For(d)
			if len(missing) > 0 || len(sc.Steps) == 0 || d == phrOnly && sc.ID != "S-17" {
				continue
			}
			last := len(sc.Steps) - 1
			before := opening
			if last == 0 {
				before = []turn{{}}
			}
			for n, b := range before {
				for _, c := range combinations {
					for _, o := range answers(last) {
						turns := []turn{{c.asked, c.done, o}}
						if last > 0 {
							turns = []turn{b, turns[0]}
						}
						for i, change := range changes {
							if i > 0 && n%7 != 0 { // enough with some
								continue
							}
							a := attemptOf(sc, turns...)
							if !change(a.Exchanges) {
								continue
							}
							v := sc.Judge(suite.Settings{Declarations: d, Tolerance: time.Minute}, a.Exchanges)
							f(&suite.Report{Declarations: d, Tolerance: "1m0s", Scenarios: []suite.ScenarioReport{{ID: sc.ID, Title: sc.Title, Attempts: 1, Verdicts: v.Verdicts, NotJudged: v.Pending, Notes: v.Notes, Exchanges: a.Exchanges}}})
						}
					}
				}
			}
		}
	}
}

func TestEveryFailureIsInOneFinding(t *testing.T) {
	compare := func(a, b suite.Verdict) int {
		return strings.Compare(a.Entry+a.Rule+a.Reason, b.Entry+b.Rule+b.Reason)
	}
	rules, seen := map[string]bool{}, map[string]bool{}
	eachCase(func(r *suite.Report) {
		var want, got []suite.Verdict
		for _, v := range r.Scenarios[0].Verdicts {
			if v.Outcome == suite.NotMet || v.Outcome == suite.Departs {
				want = append(want, v)
				rules[v.Rule] = true
			}
		}
		for _, f := range newFindings(r) {
			got = append(got, f.Verdicts...)
			seen[f.Kind] = true
			if _, ok := problems[f.Kind]; !ok {
				t.Fatalf("no text for %+v", f.Verdicts)
			}
			if f.Title == "" || f.Should == "" || len(f.Rows) == 0 || len(f.Entries) == 0 {
				t.Fatalf("incomplete: %+v", f)
			}
		}
		slices.SortFunc(want, compare)
		slices.SortFunc(got, compare)
		if !slices.Equal(got, want) {
			t.Fatalf("%s: found %+v, want %+v", r.Scenarios[0].ID, got, want)
		}
	})
	for k := range problems {
		if !seen[k] {
			t.Errorf("nothing gives %s: is the text needed?", k)
		}
	}
	b, err := os.ReadFile("../../docs/scenarios.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range regexp.MustCompile(`(?m)^\| ([CX]-\d+) \|`).FindAllStringSubmatch(string(b), -1) {
		if !rules[m[1]] {
			t.Errorf("no case fails %s", m[1])
		}
	}
	for _, id := range []string{"S-02", "S-03", "S-04", "S-07", "S-08", "S-09", "S-10", "S-11", "S-12", "S-13", "S-14", "S-15", "S-16", "S-17", "S-18", "S-19", "S-20", "S-21"} {
		if !rules[id] {
			t.Errorf("no case fails %s", id)
		}
	}
}

// The texts say what was completed and asserted: check it against the evidence.
func TestFindingsAreTrue(t *testing.T) {
	eachCase(func(r *suite.Report) {
		for _, f := range newFindings(r) {
			for _, w := range f.Rows {
				x := w.x
				success := x.Response != nil && x.Response.Status == suite.StatusSuccess
				bad := false
				switch f.Kind {
				case "false-general":
					bad = generalDone(w.done, w.verified) || !asserted(x, suite.GeneralID)
				case "false-phr", "remembered-phr", "stepup-claimed":
					bad = phrDone(w.done, w.verified) || !asserted(x, suite.PHRID)
				case "downgrade-general":
					bad = generalDone(w.done, w.verified) || !success
				case "downgrade-phr":
					bad = phrDone(w.done, w.verified) || !success
				case "error-general", "missing-general", "phr-for-general", "extra-phr":
					bad = !generalDone(w.done, w.verified)
				case "error-phr", "missing-phr", "general-for-phr":
					bad = !phrDone(w.done, w.verified)
				case "stranded", "stranded-done", "stranded-unknown":
					bad = x.Response != nil
				case "empty":
					bad = !success || x.Response.Assertions != 0
				case "code", "code-unknown":
					bad = success || x.Response.SecondStatus == suite.StatusNoAuthnContext
				case "extra-other":
					bad = len(refs(x)) < 2
				case "time-early":
					bad = !strings.Contains(w.Note, "before the login")
				case "forced", "time-reuse", "time-remembered":
					bad = len(x.Answers.Asked) > 0
				case "either":
					bad = !slices.Contains(w.done, suite.PHRFactor) || slices.Contains(w.done, suite.Password) || w.verified
				case "stepup":
					bad = slices.Contains(x.Answers.Asked, suite.PHRFactor)
				}
				if bad {
					t.Fatalf("%s does not follow from %+v, %+v", f.Kind, x.Answers, x.Response)
				}
			}
		}
	})
}

func TestFindingsWorstFirst(t *testing.T) {
	soon := began(0).Add(5 * time.Second)
	r := judged(everything,
		played("S-21", turn{pw, pw, asserts(soon, passwordClass)}),
		played("S-04", turn{gen, pw, fails("")}),
		played("S-06", turn{gen, gen, asserts(soon, suite.PHRID)}))
	fs := newFindings(r)
	if got := kinds(fs); !slices.Equal(got, []string{"false-phr", "code", "unknown"}) {
		t.Fatal(got)
	}
	if fs[0].Outcome != suite.NotMet || fs[2].Outcome != suite.Departs {
		t.Errorf("%+v", fs)
	}
}

func TestVerdictWithoutATextIsKept(t *testing.T) {
	r := &suite.Report{Tolerance: "1m0s", Scenarios: []suite.ScenarioReport{{ID: "S-03", Verdicts: []suite.Verdict{{Entry: "R-4.1-a", Scenario: "S-03", Outcome: suite.NotMet, Rule: "C-99", Reason: "something new"}}}}}
	fs := newFindings(r)
	if len(fs) != 1 || len(fs[0].Verdicts) != 1 || !strings.Contains(fs[0].Title, "Something new") {
		t.Errorf("%+v", fs)
	}
}

func TestRows(t *testing.T) {
	at := began(0).Add(5 * time.Second)
	unsigned := fails("urn:oasis:names:tc:SAML:2.0:status:AuthnFailed")
	unsigned.Signed = false
	r := judged(everything, played("S-04", turn{gen, pw, unsigned}),
		played("S-14", turn{gen, gen, asserts(at, suite.GeneralID)}, turn{nil, nil, asserts(began(1), suite.GeneralID)}))
	fs := newFindings(r)
	if len(fs) != 2 {
		t.Fatal(kinds(fs))
	}
	w := fs[0].Rows[0]
	if w.Asked != "General MFA" || w.Completed != "The password, but not the second factor, which the IdP asked for." || w.Answer != "Error: Responder, AuthnFailed" || !w.Unsigned {
		t.Errorf("%+v", w)
	}
	w = fs[1].Rows[0]
	if w.Asked != "General MFA, again in the same session" || w.Completed != "Nothing: the IdP did not ask. Earlier in the session: the password and the second factor." || w.Answer != "Success" ||
		len(w.Values) != 1 || w.Values[0].Name != "General MFA" || w.Note != "AuthnInstant moved from 03:00:05 to 03:10:00 UTC." {
		t.Errorf("%+v", w)
	}
}

func TestHintsFollowFromTheEvidence(t *testing.T) {
	at := began(0).Add(5 * time.Second)
	look := func(id string, turns ...turn) string {
		return newFindings(judged(everything, played(id, turns...)))[0].Look
	}
	if got := look("S-04", turn{gen, pw, asserts(at, suite.GeneralID)}); !strings.Contains(got, "cancels or fails") {
		t.Error(got)
	}
	if got := look("S-04", turn{pw, pw, asserts(at, suite.GeneralID)}); !strings.Contains(got, "did not ask for the missing factor") {
		t.Error(got)
	}
	if got := look("S-03", turn{gen, gen, asserts(at.Add(2*time.Hour), suite.GeneralID)}); !strings.Contains(got, "time zone") {
		t.Error(got)
	}
	if got := look("S-03", turn{gen, gen, asserts(at.Add(2*time.Hour+20*time.Minute), suite.GeneralID)}); strings.Contains(got, "time zone") {
		t.Error(got)
	}
}

func TestCompletedInWords(t *testing.T) {
	either := []suite.Factor{suite.Password, suite.PHRFactor}
	for want, a := range map[string]suite.Answers{
		"Nothing: the IdP did not ask.": {},
		"Nothing of what the IdP offered: the password or the phishing-resistant authenticator.": {Asked: either, Choice: true},
		"The password, chosen among what the IdP offered.":                                       {Asked: either, Completed: pw, Choice: true},
	} {
		if got := completed(&a); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}

func TestCompletedSaysHowTheAuthenticatorWasUsed(t *testing.T) {
	for v, want := range map[suite.Verification]string{
		suite.Verified:            "The phishing-resistant authenticator with a PIN, fingerprint or face, but not the password, which the IdP asked for.",
		suite.NotVerified:         "The phishing-resistant authenticator without a PIN, fingerprint or face, but not the password, which the IdP asked for.",
		suite.VerificationUnknown: "The phishing-resistant authenticator, but not the password, which the IdP asked for.",
	} {
		if got := completed(&suite.Answers{Asked: res, Completed: key, Verification: v}); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
	if got := completed(&suite.Answers{Asked: res, Completed: res, Verification: suite.NotVerified}); got != "The password and the phishing-resistant authenticator." {
		t.Errorf("with the password it does not matter: %q", got)
	}
}

func TestTouchSaysWhereToLook(t *testing.T) {
	a := played("S-08", turn{key, key, asserts(began(0).Add(5*time.Second), suite.PHRID)})
	usedAs(suite.NotVerified)(a.Exchanges)
	if got := newFindings(judged(everything, a))[0].Look; !strings.Contains(got, "without checking that it asked for a PIN, fingerprint or face") || strings.Contains(got, "exempt") {
		t.Error(got)
	}
}
