package server

import (
	"slices"
	"testing"
	"time"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/suite"
)

var (
	clock    = time.Date(2026, 1, 2, 10, 0, 0, 0, time.UTC)
	allOf    = suite.Settings{Declarations: suite.Declarations{General: true, PHR: true, RememberDevice: true, UserG: true, UserP: true, UserPGeneral: true}, Tolerance: time.Minute}
	arrived  = &suite.Observation{Status: suite.StatusSuccess}
	yes, no  = true, false
	password = &suite.Answers{Asked: []suite.Factor{suite.Password}, Completed: []suite.Factor{suite.Password}}
)

func TestStep(t *testing.T) {
	first := func(x suite.Exchange) *suite.Exchange { x.Sent, x.Received = clock, clock; return &x }
	done := first(suite.Exchange{Response: arrived, Answers: password})
	for _, tt := range []struct {
		name string
		id   string
		xs   []*suite.Exchange
		now  time.Duration // since the first exchange
		want []phase
		left time.Duration
	}{
		{"nothing started", "S-10", nil, 0, []phase{later, later}, 0},
		{"started", "S-10", []*suite.Exchange{{}, {}}, 0, []phase{open, later}, 0},
		{"request sent", "S-10", []*suite.Exchange{{Sent: clock}, {}}, 0, []phase{waiting, later}, 0},
		{"refused", "S-10", []*suite.Exchange{{Sent: clock, Response: &suite.Observation{Refusal: "no"}}, {}}, 0, []phase{waiting, later}, 0},
		{"still trying", "S-10", []*suite.Exchange{{Sent: clock, Answers: &suite.Answers{StillTrying: &yes}}, {}}, 0, []phase{waiting, later}, 0},
		{"response", "S-10", []*suite.Exchange{first(suite.Exchange{Response: arrived}), {}}, 0, []phase{questions, later}, 0},
		{"response after answers", "S-10", []*suite.Exchange{first(suite.Exchange{Response: arrived, Answers: &suite.Answers{StillTrying: &yes}}), {}}, 0, []phase{questions, later}, 0},
		{"answered, too early for the next", "S-10", []*suite.Exchange{done, {}}, time.Minute, []phase{settled, pause}, 70 * time.Second},
		{"part of a second left", "S-10", []*suite.Exchange{done, {}}, 129*time.Second + 1, []phase{settled, pause}, time.Second},
		{"the wait is over", "S-10", []*suite.Exchange{done, {}}, 130 * time.Second, []phase{settled, open}, 0},
		{"no wait", "S-11", []*suite.Exchange{done, {}}, 0, []phase{settled, open}, 0},
		{"a question left", "S-10", []*suite.Exchange{first(suite.Exchange{Response: arrived, Answers: &suite.Answers{Asked: key, Completed: key}}), {}}, time.Hour, []phase{questions, later}, 0},
		{"nobody knows", "S-10", []*suite.Exchange{first(suite.Exchange{Response: arrived, Answers: &suite.Answers{Asked: key, Completed: key, Verification: suite.VerificationUnknown}}), {}}, time.Hour, []phase{settled, open}, 0},
		{"abandoned", "S-10", []*suite.Exchange{{Sent: clock, Answers: &suite.Answers{StillTrying: &no, WayOut: &yes}}, {}}, 0, []phase{settled}, 0},
		{"all answered", "S-10", []*suite.Exchange{done, done}, time.Hour, []phase{settled, settled}, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var got []phase
			var left time.Duration
			for _, s := range stepsOf(allOf, suite.Find(tt.id), tt.xs, clock.Add(tt.now)) {
				got = append(got, s.Phase)
				left += s.Left
			}
			if !slices.Equal(got, tt.want) || left != tt.left {
				t.Errorf("%v, %v left", got, left)
			}
		})
	}
}

func reportWith(settings suite.Settings, attempts ...*suite.Attempt) *suite.Report {
	return suite.NewReport(settings, "idp", attempts, clock)
}

func doneAttempt(id string) *suite.Attempt {
	a := &suite.Attempt{Scenario: id}
	at := clock.Add(-time.Hour)
	for _, s := range suite.Find(id).Steps {
		a.Exchanges = append(a.Exchanges, &suite.Exchange{Request: s.Request, ForceAuthn: s.ForceAuthn, Sent: at, Received: at, Response: arrived, Answers: password})
		at = at.Add(5 * time.Minute)
	}
	return a
}

func TestStandings(t *testing.T) {
	some := allOf
	some.Declarations.PHR = false
	b := newBoard(some, reportWith(some, doneAttempt("S-02"), doneAttempt("S-08"),
		&suite.Attempt{Scenario: "S-03", Exchanges: []*suite.Exchange{{Request: suite.PHR}}},
		&suite.Attempt{Scenario: "S-04", Exchanges: []*suite.Exchange{{Request: suite.General}}}))
	want := map[string]standing{"S-01": automatic, "S-02": done, "S-03": repeat, "S-04": underWay, "S-05": unavailable, "S-06": toDo, "S-08": unavailable}
	for _, s := range b.Scenarios {
		if w, ok := want[s.ID]; ok && s.Standing != w {
			t.Errorf("%s: %s, want %s", s.ID, s.Standing, w)
		}
		if s.Stale != (s.ID == "S-03" || s.ID == "S-08") {
			t.Errorf("%s: stale %v", s.ID, s.Stale)
		}
	}
	if b.Done != 1 || b.Total != 12 {
		t.Errorf("%d of %d", b.Done, b.Total)
	}
}

func TestNextScenario(t *testing.T) {
	var all []*suite.Attempt
	for _, s := range suite.Scenarios {
		if len(s.Steps) > 0 {
			all = append(all, doneAttempt(s.ID))
		}
	}
	without := func(ids ...string) (out []*suite.Attempt) {
		for _, a := range all {
			if !slices.Contains(ids, a.Scenario) {
				out = append(out, a)
			}
		}
		return out
	}
	half := &suite.Attempt{Scenario: "S-09", Exchanges: []*suite.Exchange{{Request: suite.General, Sent: clock}}}
	for _, tt := range []struct {
		name     string
		attempts []*suite.Attempt
		after    string
		want     string
	}{
		{"nothing done", nil, "", "S-02"}, // S-01 needs no tester
		{"in order", []*suite.Attempt{doneAttempt("S-02")}, "", "S-03"},
		{"first what is under way", []*suite.Attempt{half}, "", "S-09"},
		{"what follows this one", nil, "S-07", "S-08"},
		{"from the start again", without("S-03"), "S-07", "S-03"},
		{"S-20 needs a broken IdP, so it is the last", without("S-20", "S-21"), "", "S-21"},
		{"only S-20 left", without("S-20"), "", "S-20"},
		{"not itself", without("S-07"), "S-07", ""},
		{"all done", all, "", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := ""
			if s := newBoard(allOf, reportWith(allOf, tt.attempts...)).NextAfter(tt.after); s != nil {
				got = s.ID
			}
			if got != tt.want {
				t.Errorf("%q, want %q", got, tt.want)
			}
		})
	}
}
