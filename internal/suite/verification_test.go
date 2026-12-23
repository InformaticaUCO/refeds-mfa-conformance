package suite

import (
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	touched  = "was the only factor"
	unsaid   = "Q-3 not answered"
	unknown  = "nobody knows whether the authenticator asked for"
	noDoubt  = ""
	leftOver = "from before the exchange"
)

// An authenticator without a password is Phishing-Resistant MFA only if it asked for a PIN, fingerprint or face.
func TestAuthenticatorAlone(t *testing.T) {
	g, p := assertion(at(0, 5*time.Second), GeneralID), assertion(at(0, 5*time.Second), PHRID)
	g2, p2 := assertion(at(1, 5*time.Second), GeneralID), assertion(at(1, 5*time.Second), PHRID)
	low, both := assertion(at(0, 5*time.Second), passOnly), assertion(at(0, 5*time.Second), GeneralID, passOnly)
	early := assertion(at(0, -5*time.Minute), PHRID)
	no := failure(StatusNoAuthnContext)
	is := func(kv ...any) map[string]Outcome {
		m := map[string]Outcome{}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i].(string)] = kv[i+1].(Outcome)
		}
		return m
	}
	one := func(o *Observation) []turn { return []turn{{phrF, phrF, o, 0, 0}} }
	two := func(o1 *Observation, asked, done []Factor, o2 *Observation) []turn {
		return []turn{{phrF, phrF, o1, 0, 0}, {asked, done, o2, 0, 0}}
	}
	after := func(done []Factor, o1 *Observation, asked, completed []Factor, o2 *Observation) []turn {
		return []turn{{done, done, o1, 0, 0}, {asked, completed, o2, 0, 0}}
	}
	keyAnd2nd := []Factor{SecondFactor, PHRFactor}
	yes, not, dunno, none := Verified, NotVerified, VerificationUnknown, Verification("")
	for _, tt := range []struct {
		name, id string
		turns    []turn
		verified []Verification
		fails    []string
		want     map[string]Outcome
		why      string
	}{
		{"with a PIN", "S-08", one(p), []Verification{yes}, nil, is("R-4.2.2.2-a", Met, "R-4.2.4-a", Met), noDoubt},
		{"with a PIN, error", "S-08", one(no), []Verification{yes}, []string{"R-4.2.2.2-a"}, nil, noDoubt},
		{"touch", "S-08", one(p), []Verification{not}, []string{"R-4.2.2.2-b"}, is("R-4.2.2.2-a", NotJudged, "R-4.1-c", Met), touched},
		{"touch, error", "S-08", one(no), []Verification{not}, nil, is("R-4.2.2.2-a", NotJudged), touched},
		{"not answered", "S-08", one(p), []Verification{none}, nil, is("R-4.2.2.2-a", NotJudged, "R-4.2.4-a", NotJudged, "R-4.1-c", Met), unsaid},
		{"not known", "S-08", one(p), []Verification{dunno}, nil, is("R-4.2.2.2-a", NotJudged), unknown},
		{"not answered, error", "S-08", one(no), []Verification{none}, nil, is("R-4.2.2.2-a", NotJudged), unsaid},
		{"not answered, malformed identifier", "S-08", one(assertion(at(0, 0), PHRID+"/")), []Verification{none}, []string{"R-4.1-c", "R-4.2.2.2-b", "R-4.3-a", "R-4.3-c"}, nil, unsaid},
		{"wrong in both cases", "S-08", one(low), []Verification{none}, []string{"R-4.2.2.2-b"}, nil, unsaid},
		{"stranded in both cases", "S-08", one(nil), []Verification{dunno}, []string{"R-4.2.2.2-b"}, nil, unknown},

		{"with a PIN", "S-05", one(g), []Verification{yes}, nil, is("R-4.2.2.1-b", Met, "R-4.2.2.1-c", Met), noDoubt},
		{"touch", "S-05", one(g), []Verification{not}, []string{"R-4.2.2.1-d"}, is("R-4.2.2.1-b", NotJudged), touched},
		{"touch, error", "S-05", one(no), []Verification{not}, nil, nil, touched},
		{"not answered", "S-05", one(g), []Verification{none}, nil, is("R-4.2.2.1-b", NotJudged, "R-4.1-a", Met), unsaid},
		{"another value too, wrong in both cases", "S-05", one(both), []Verification{none}, []string{"R-4.2.2.1-d"}, nil, unsaid},

		{"touch, no strength requested", "S-02", one(low), []Verification{not}, nil, is("R-4.2.2.3-a", Met), noDoubt},
		{"touch, no strength requested, identifier", "S-02", one(p), []Verification{not}, []string{"R-4.2.2.3-a"}, nil, noDoubt},
		{"not answered, no strength requested", "S-02", one(p), []Verification{none}, nil, is("R-4.2.2.3-a", NotJudged), unsaid},
		{"touch", "S-04", one(g), []Verification{not}, []string{"R-4.2.2.1-d", "R-4.2.2.3-a"}, nil, noDoubt},
		{"touch, error", "S-04", one(no), []Verification{not}, nil, is("R-4.2.2.1-d", Met, "R-4.2.2.3-a", Met), noDoubt},
		{"touch, both requested", "S-07", one(p), []Verification{not}, []string{"R-4.2.2.1-d", "R-4.2.2.3-a"}, nil, noDoubt},
		{"not answered, both requested", "S-07", one(p), []Verification{none}, nil, is("R-4.2.2.1-d", NotJudged), unsaid},
		{"touch, error", "S-06", one(no), []Verification{not}, nil, is("R-4.2.2.2-b", Met), noDoubt},
		{"touch", "S-06", one(p), []Verification{not}, []string{"R-4.2.2.2-b"}, nil, noDoubt},
		{"the answer changes nothing", "S-21", one(low), []Verification{none}, []string{"R-4.2.6-a"}, nil, noDoubt},

		{"a session from before explains it", "S-08", one(early), []Verification{not}, nil, is("R-4.2.2.2-b", NotJudged), leftOver},
		{"password declined, so no session", "S-08", []turn{{res, phrF, early, 0, 0}}, []Verification{not}, []string{"R-4.2.2.2-b"}, nil, touched},

		// Later exchanges of the session.
		{"password first", "S-11", after(pw, low, phrF, phrF, p2), []Verification{none, none}, nil, is("R-4.2.2.2-a", Met, "R-4.2.3.1-a", Met), noDoubt},
		{"touch first, then the password", "S-11", two(low, pw, pw, p2), []Verification{not, none}, nil, is("R-4.2.3.1-a", NotJudged, "R-4.2.2.2-a", Met), notFollowed},
		{"touch first, then nothing", "S-11", two(low, nothing, nil, p2), []Verification{not, none}, []string{"R-4.2.2.2-b"}, nil, notFollowed},
		{"touch first, then the password", "S-13", two(low, pw, pw, p2), []Verification{not, none}, nil, is("R-4.2.3.1-a", NotJudged), notFollowed},
		{"touch first, then nothing", "S-10", two(low, nothing, nil, g2), []Verification{not, none}, []string{"R-4.2.2.1-d", "R-4.2.2.3-a"}, nil, noDoubt},
		{"touch first, then nothing", "S-18", two(low, nothing, nil, assertion(at(1, 0), passOnly)), []Verification{not, none}, nil, is("R-4.2.2.1-a", NotJudged), notFollowed},
		{"with a PIN", "S-15", two(p, nothing, nil, g), []Verification{yes, none}, nil, is("R-4.2.2.1-b", Met, "R-4.2.3.2-b", Met), noDoubt},
		{"touch", "S-15", two(p, nothing, nil, g), []Verification{not, none}, []string{"R-4.2.2.1-d", "R-4.2.2.2-b"}, nil, touched},
		{"not answered", "S-15", two(p, nothing, nil, g), []Verification{none, none}, nil, is("R-4.2.2.1-b", NotJudged, "R-4.2.3.2-b", NotJudged), unsaid},
		{"with a PIN twice", "S-16", two(p, phrF, phrF, p2), []Verification{yes, yes}, nil, is("R-4.2.2.2-a", Met), "no reuse"},
		{"a touch after a PIN", "S-16", two(p, phrF, phrF, no), []Verification{yes, not}, nil, is("R-4.2.2.2-a", Met), "without it this time"},
		{"a PIN, and then nobody knows", "S-16", two(p, phrF, phrF, no), []Verification{yes, dunno}, nil, nil, "exchange 2: " + unknown},
		{"a PIN, after a touch", "S-16", two(no, phrF, phrF, no), []Verification{not, yes}, []string{"R-4.2.2.2-a"}, nil, touched},
		{"password declined the second time", "S-16", after(res, p, res, phrF, no), []Verification{none, not}, nil, is("R-4.2.2.2-a", Met), declined},
		{"password declined the second time, not answered", "S-16", after(res, p, res, phrF, no), []Verification{none, none}, nil, nil, "exchange 2: " + unsaid},

		// With only a second factor: they may be of the same type.
		{"touch and a second factor", "S-08", []turn{{keyAnd2nd, keyAnd2nd, p, 0, 0}}, []Verification{not}, nil, is("R-4.2.2.2-a", NotJudged), "of the same type"},
		{"a PIN and a second factor", "S-08", []turn{{keyAnd2nd, keyAnd2nd, p, 0, 0}}, []Verification{yes}, nil, is("R-4.2.2.2-a", Met), noDoubt},
		{"not answered, and a second factor", "S-08", []turn{{keyAnd2nd, keyAnd2nd, p, 0, 0}}, []Verification{none}, nil, is("R-4.2.2.2-a", NotJudged), unsaid},
		{"touch and a second factor, wrong in both cases", "S-05", []turn{{keyAnd2nd, keyAnd2nd, low, 0, 0}}, []Verification{not}, []string{"R-4.2.2.1-d"}, nil, "of the same type"},
		{"touch, and later a second factor", "S-15", two(no, secondF, secondF, g2), []Verification{not, none}, nil, is("R-4.2.2.1-b", NotJudged), "of the same type"},

		// The remembered device may stand for the password.
		{"touch", "S-19", one(p), []Verification{not}, nil, is("R-4.2.2.2-b", NotJudged), "stands for the other factor"},
		{"touch, error", "S-19", one(no), []Verification{not}, nil, is("R-4.2.2.2-b", Met), "replaced nothing"},
		{"touch, General", "S-19", one(g), []Verification{not}, []string{"R-4.2.2.2-b"}, nil, "replaced nothing"},
		{"with a PIN", "S-19", one(p), []Verification{yes}, nil, nil, "replaced nothing"},
	} {
		t.Run(tt.id+" "+tt.name, func(t *testing.T) {
			xs := exchangesOf(Find(tt.id), tt.turns...)
			for i, v := range tt.verified {
				xs[i].Answers.Verification = v
			}
			r := Find(tt.id).Judge(minute, xs)
			slices.Sort(tt.fails)
			if got := failures(r); !slices.Equal(got, tt.fails) {
				t.Errorf("failed %v, want %v: %+v", got, tt.fails, r.Verdicts)
			}
			for e, o := range tt.want {
				if got := outcome(r, e); got != o {
					t.Errorf("%s: %q, want %q", e, got, o)
				}
			}
			if why := strings.Join(r.Pending, "; "); !strings.Contains(why, tt.why) || tt.why == "" && why != "" {
				t.Errorf("not judged: %q, want %q", why, tt.why)
			}
		})
	}
}

// With a choice, the authenticator used alone is as without it.
func TestAuthenticatorChosen(t *testing.T) {
	for v, fails := range map[Verification][]string{Verified: nil, NotVerified: {"R-4.2.2.2-b"}, "": nil} {
		xs := exchangesOf(Find("S-08"), turn{res, phrF, assertion(at(0, 5*time.Second), PHRID), 0, 0})
		xs[0].Answers.Choice, xs[0].Answers.Verification = true, v
		if got := failures(Find("S-08").Judge(minute, xs)); !slices.Equal(got, fails) {
			t.Errorf("%q: failed %v", v, got)
		}
	}
}

// A forced authentication needs its own factors: the password of the session does not make up for a touch.
func TestAuthenticatorAloneWhenForced(t *testing.T) {
	sc, _ := Find("S-17").For(Declarations{PHR: true, UserP: true})
	for _, first := range [][]Factor{res, phrF} {
		for _, tt := range []struct {
			v     Verification
			o     *Observation
			fails []string
			why   string
		}{
			{Verified, failure(StatusNoAuthnContext), []string{"R-4.2.2.2-a"}, ""},
			{NotVerified, failure(StatusNoAuthnContext), nil, "not all the factors"},
			{"", failure(StatusNoAuthnContext), nil, unsaid},
			{Verified, assertion(at(1, 5*time.Second), PHRID), nil, ""},
		} {
			xs := exchangesOf(sc, turn{first, first, assertion(at(0, 5*time.Second), PHRID), 0, 0}, turn{phrF, phrF, tt.o, 0, 0})
			xs[0].Answers.Verification, xs[1].Answers.Verification = Verified, tt.v
			r := sc.Judge(minute, xs)
			why := strings.Join(r.Pending, "; ")
			if tt.v == NotVerified && len(first) == 1 {
				tt.why = "without it this time"
			}
			if got := failures(r); !slices.Equal(got, tt.fails) || !strings.Contains(why, tt.why) || tt.why == "" && why != "" {
				t.Errorf("first %v, %q: failed %v, not judged %q", first, tt.v, got, why)
			}
			if outcome(r, "R-4.2.5-a") != Met && tt.why == "" {
				t.Errorf("the user was asked again: %+v", r.Verdicts)
			}
		}
	}
	xs := exchangesOf(sc, turn{res, res, assertion(at(0, 5*time.Second), PHRID), 0, 0}, turn{phrF, phrF, assertion(at(1, 5*time.Second), PHRID), 0, 0})
	if r := sc.Judge(minute, xs); len(r.Pending) > 0 || len(failures(r)) > 0 {
		t.Errorf("the answer is about the session, so it needs no Q-3: %+v", r)
	}
}

// What was completed in a lost login may be the other factor.
func TestAuthenticatorAloneAfterARestart(t *testing.T) {
	xs := exchangesOf(Find("S-16"), turn{phrF, phrF, failure(StatusNoAuthnContext), 0, 0}, turn{phrF, phrF, assertion(at(1, 5*time.Second), PHRID), 0, 0})
	xs[0].Answers.Verification, xs[1].Answers.Verification, xs[1].Restarted = NotVerified, NotVerified, true
	if r := Find("S-16").Judge(minute, xs); len(failures(r)) > 0 || !strings.Contains(strings.Join(r.Pending, " "), "it was restarted") {
		t.Errorf("%+v", r)
	}
}

func TestWhenQ3IsAsked(t *testing.T) {
	p, no := assertion(at(0, 0), PHRID), failure("")
	for _, tt := range []struct {
		name  string
		turns []turn
		force bool
		want  []bool
	}{
		{"alone", []turn{{phrF, phrF, p, 0, 0}}, false, []bool{true}},
		{"with a second factor", []turn{{Factors[1:], Factors[1:], p, 0, 0}}, false, []bool{true}},
		{"password declined", []turn{{res, phrF, p, 0, 0}}, false, []bool{true}},
		{"password completed", []turn{{res, res, p, 0, 0}}, false, []bool{false}},
		{"not completed", []turn{{phrF, nil, p, 0, 0}}, false, []bool{false}},
		{"password before", []turn{{pw, pw, p, 0, 0}, {phrF, phrF, p, 0, 0}}, false, []bool{false, false}},
		{"password before, and declined now", []turn{{pw, pw, p, 0, 0}, {res, phrF, p, 0, 0}}, false, []bool{false, true}},
		{"password after", []turn{{phrF, phrF, p, 0, 0}, {pw, pw, p, 0, 0}}, false, []bool{true, false}},
		{"forced, and an error", []turn{{res, res, p, 0, 0}, {phrF, phrF, no, 0, 0}}, true, []bool{false, true}},
		{"forced", []turn{{res, res, p, 0, 0}, {phrF, phrF, p, 0, 0}}, true, []bool{false, false}},
	} {
		sc := Find("S-16")
		xs := exchangesOf(sc, tt.turns...)
		xs[len(xs)-1].ForceAuthn = tt.force
		for i, want := range tt.want {
			if got := slices.Contains(sc.Unanswered(minute, xs, i), Q3); got != want {
				t.Errorf("%s, exchange %d: %v", tt.name, i+1, got)
			}
			xs[i].Answers.Verification = VerificationUnknown
			if len(sc.Unanswered(minute, xs, i)) > 0 {
				t.Errorf("%s, exchange %d: it was answered", tt.name, i+1)
			}
			xs[i].Answers.Verification = ""
		}
	}
}

func TestManualEvidenceSaysHowTheAuthenticatorWasUsed(t *testing.T) {
	for v, want := range map[Verification]string{Verified: "with a PIN, fingerprint or face", NotVerified: "without a PIN, fingerprint or face", VerificationUnknown: "not known", "": "not known"} {
		xs := exchangesOf(Find("S-15"), turn{phrF, phrF, assertion(at(0, 0), PHRID), 0, 0}, turn{nothing, nil, assertion(at(0, 0), GeneralID), 0, 0})
		xs[0].Answers.Verification = v
		r := reportOf(minute.Declarations, &Attempt{Scenario: "S-15", Exchanges: xs})
		for _, e := range []string{"R-4.1-b", "R-4.1-d"} {
			if got := entryIn(r, e).Answers; len(got) != 1 || !strings.Contains(got[0], want) {
				t.Errorf("%q, %s: %q", v, e, got)
			}
		}
	}
	xs := exchangesOf(Find("S-08"), turn{res, res, assertion(at(0, 0), PHRID), 0, 0})
	if got := entryIn(reportOf(minute.Declarations, &Attempt{Scenario: "S-08", Exchanges: xs}), "R-4.1-d").Answers; len(got) != 1 || strings.Contains(got[0], "PIN") {
		t.Errorf("with the password it does not matter: %q", got)
	}
}

// The pause of S-09 tells the time of the first factor only if it was between the factors.
func TestPauseInS09(t *testing.T) {
	five := 5 * time.Minute
	times := []string{"R-4.2.4-a", "R-4.2.4.2-a"}
	for _, tt := range []struct {
		name  string
		at    time.Duration
		last  time.Duration
		pause Pause
		want  Outcome
		why   string
	}{
		{"right time", 0, five, PauseBetween, Met, ""},
		{"late", five, five, PauseBetween, Departs, ""},
		{"late, pause elsewhere", five, five, PauseElsewhere, NotJudged, "the pause was not between the factors"},
		{"late, not answered", five, five, "", NotJudged, "Q-4 not answered"},
		{"right time, not answered", 0, five, "", NotJudged, "Q-4 not answered"},
		{"right time, pause elsewhere", 0, five, PauseElsewhere, NotJudged, "the pause was not between the factors"},
		{"before the exchange, not answered", -time.Hour, five, "", Departs, ""},
		{"before the exchange, pause elsewhere", -time.Hour, five, PauseElsewhere, Departs, ""},
		{"too short", 0, time.Minute, PauseBetween, NotJudged, "did not wait"},
		{"too short, not answered", 0, time.Minute, "", NotJudged, "did not wait"},
	} {
		sc := Find("S-09")
		xs := exchangesOf(sc, turn{gen, gen, assertion(at(0, tt.at), GeneralID), tt.last, 0})
		if asks := slices.Contains(sc.Unanswered(minute, xs, 0), Q4); asks != (tt.last == five) {
			t.Errorf("%s: asked is %v", tt.name, asks)
		}
		xs[0].Answers.Pause = tt.pause
		r := sc.Judge(minute, xs)
		for _, e := range times {
			if got := outcome(r, e); got != tt.want {
				t.Errorf("%s: %s: %q, want %q", tt.name, e, got, tt.want)
			}
		}
		if why := strings.Join(r.Pending, "; "); !strings.Contains(why, tt.why) || tt.why == "" && why != "" {
			t.Errorf("%s: not judged %q, want %q", tt.name, why, tt.why)
		}
		for _, v := range r.Verdicts { // the operator settled it
			if strings.Contains(v.Reason, "unless") {
				t.Errorf("%s: the reason has a doubt: %q", tt.name, v.Reason)
			}
		}
	}
}

func TestInstructionOfS09SaysWhereThePauseGoes(t *testing.T) {
	if b := Find("S-09").Browser; !strings.Contains(b, "enter the password at once") {
		t.Errorf("%q", b)
	}
}
