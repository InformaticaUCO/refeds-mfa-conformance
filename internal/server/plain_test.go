package server

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/suite"
)

func TestEveryRequirementIsInPlainWords(t *testing.T) {
	covered := map[string]bool{}
	for _, s := range suite.Scenarios {
		if scenarioTexts[s.ID] == "" {
			t.Errorf("nothing says what %s tests", s.ID)
		}
		for _, e := range s.Covers {
			covered[e] = true
		}
	}
	for _, e := range suite.Catalogue {
		if e.Manual {
			continue
		}
		if x := requirementTexts[e.ID]; x.Says == "" || x.When == "" {
			t.Errorf("%s has no text", e.ID)
		}
		if !covered[e.ID] {
			t.Errorf("%s: no scenario covers it", e.ID)
		}
	}
	if len(requirementTexts)+15 != len(suite.Catalogue) || len(scenarioTexts) != len(suite.Scenarios) {
		t.Error("a text of something that does not exist")
	}
}

func TestEveryReasonIsInPlainWords(t *testing.T) {
	eachCase(func(r *suite.Report) {
		s := r.Scenarios[0]
		for _, v := range s.Verdicts {
			if !isFailure(v.Outcome) && inPlainWords(v.Reason) == "" {
				t.Fatalf("no text for %s, %s: %q", v.Entry, v.Scenario, v.Reason)
			}
		}
		for _, why := range s.NotJudged {
			if a := adviceFor(why); a.Why == "" || a.Do == "" && a.Action != none {
				t.Fatalf("no advice for %q", why)
			}
			if a := adviceFor(why); a.Do == "Start again from the home page." && !strings.Contains(why, "does not fit") {
				t.Fatalf("no text of its own for %q", why)
			}
		}
	})
	for _, why := range []string{"not run", "exchange 1: not started", "exchange 2: no response yet", "exchange 1: Q-1 not answered", "exchange 1: the answers are from before the response: confirm or correct them now that it has arrived", "exchange 1: Q-2 not answered",
		"exchange 1: the tester stopped although the IdP offered a way forward or back", "exchange 1: the clock of the IdP differs by 2m0s, more than the tolerance; its times are not judged against ours. Synchronise the clocks or raise clock_tolerance",
		"the tester did not wait 2m10s between factors", "exchange 1: response refused: wrong audience", "needs the declarations [D-1]", "the last attempt does not fit the current declarations or clock tolerance: repeat the scenario"} {
		if a := adviceFor(why); a.Why == "" || a.Do == "" || a.Action == none {
			t.Errorf("no advice for %q: %+v", why, a)
		}
	}
	if a := adviceFor("exchange 1: the answers are from before the response: confirm or correct them now that it has arrived"); a.Action != finish || !strings.Contains(a.Do, "confirm") {
		t.Errorf("the login is over: %+v", a)
	}
	for reason, do := range map[string]string{
		"exchange 1: it was restarted, and the IdP did not ask again for every factor, so what was completed in the lost login may still count: start the scenario again with a fresh browser":                     "fresh browser",
		"exchange 1: it was restarted, and the IdP did not ask again for every factor, so what was completed in the lost login may still count: start the scenario again, with a remembered device and no session": "remembered device",
		"exchange 1: only a second factor was completed, without a password: either there was a session already, or that authenticator does both factors":                                                          "two separate factors",
		"AuthnInstant may be the time of the lost login, because an exchange was restarted: start the scenario again with a fresh browser":                                                                         "fresh browser",
		"the tester completed nothing, so no factor can have been bypassed: repeat the scenario and complete the password":                                                                                         "Complete the password",
		"the tester did not wait 2m10s between factors: repeat the scenario, enter the password at once and wait after it":                                                                                         "after it",
	} {
		if a := adviceFor(reason); a.Action != doAgain || !strings.Contains(a.Do, do) {
			t.Errorf("%q: %+v", reason, a)
		}
	}
	if a := adviceFor("exchange 2: the answers do not tell whether a second factor was asked for after the password. Correct them"); a.Action != finish || !strings.Contains(a.Do, "Correct the answers") {
		t.Errorf("there is no need to repeat it: %+v", a)
	}
	const how = "whether the authenticator asked for a PIN, fingerprint or face"
	for reason, want := range map[string]advice{
		"exchange 1: Q-3 not answered: " + how:    {Action: finish, Do: "Answer the question"},
		"exchange 1: nobody knows " + how + ": x": {Action: doAgain, Do: "complete the password too"},
		"exchange 1: the authenticator was the only factor, without a PIN, fingerprint or face, and the scenario needs two": {Action: doAgain, Do: "this user cannot test Phishing-Resistant MFA"},
		"exchange 1: Q-4 not answered: whether the pause was between the factors":                                           {Action: finish, Do: "Answer the question"},
		"the pause was not between the factors: repeat the scenario, enter the password at once and wait after it":          {Action: doAgain, Do: "Enter the password at once and wait after it"},
	} {
		if a := adviceFor(reason); a.Action != want.Action || !strings.Contains(a.Do, want.Do) {
			t.Errorf("%q: %+v", reason, a)
		}
	}
	if a := adviceFor("something new"); a.Action == none || !strings.Contains(a.Why, "Something new") {
		t.Errorf("an unknown reason is hidden: %+v", a)
	}
}

func scenariosOf(ts []task) (out []string) {
	for _, x := range ts {
		s := string(x.Action) + ":"
		for _, i := range x.Items {
			s += " " + i.ID
		}
		out = append(out, s)
	}
	return out
}

func TestTasks(t *testing.T) {
	at := began(0).Add(5 * time.Second)
	general := suite.Declarations{General: true, UserG: true}
	r := judged(general,
		played("S-02", turn{pw, pw, asserts(at, passwordClass)}),
		played("S-03", turn{gen, pw, fails(suite.StatusNoAuthnContext)}),
		played("S-04", turn{gen, pw, &suite.Observation{Refusal: "invalid signature"}}),
		played("S-08", turn{res, res, fails(suite.StatusNoAuthnContext)}))
	todo := newReportView(r).Tasks
	if got := scenariosOf(todo); !slices.Equal(got, []string{"Repeat: S-03", "Repeat: S-04", "Run: S-06 S-07 S-09 S-10 S-14 S-17 S-20 S-21", "Declare: S-08"}) {
		t.Errorf("%q", got)
	}
	var ids []string
	for _, x := range todo {
		for _, i := range x.Items {
			ids = append(ids, i.ID)
			if i.ID == "S-04" && !strings.Contains(i.Detail, "invalid signature") {
				t.Errorf("why was it refused? %+v", i)
			}
		}
	}
	slices.Sort(ids)
	if !slices.Equal(ids, []string{"S-03", "S-04", "S-06", "S-07", "S-08", "S-09", "S-10", "S-14", "S-17", "S-20", "S-21"}) {
		t.Errorf("%q: those of an undeclared strength are not due, but an attempt that no longer counts is told", ids)
	}
}

// What ran and gave no occasion to judge says what is missing.
func TestStuckRequirements(t *testing.T) {
	at := began(0).Add(5 * time.Second)
	claim := asserts(at, suite.GeneralID)
	var as []*suite.Attempt
	for _, s := range []string{"S-04", "S-06", "S-07", "S-21"} {
		as = append(as, played(s, turn{gen, pw, claim}))
	}
	as = append(as, played("S-13", turn{pw, pw, asserts(at, passwordClass)}, turn{key, nil, claim}))
	var got []string
	for _, e := range newReportView(judged(everything, as...)).Stuck {
		got = append(got, e.ID)
	}
	if !slices.Equal(got, []string{"R-4.2.6-b", "R-4.2.6-c", "R-4.3-h", "R-4.3-i"}) {
		t.Errorf("%q", got)
	}
}
