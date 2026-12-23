package suite

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func attemptOf(id string, gap time.Duration, xs ...*Exchange) *Attempt {
	for i, x := range xs {
		if i > 0 {
			x.Sent = xs[i-1].Received.Add(gap)
		} else {
			x.Sent = start
		}
		x.Received, x.Response = x.Sent.Add(time.Second), assertion(x.Sent, GeneralID)
		x.Answers = &Answers{Asked: gen, Completed: gen}
	}
	return &Attempt{Scenario: id, Exchanges: xs}
}

func result(r *Report, id string) ScenarioReport {
	for _, s := range r.Scenarios {
		if s.ID == id {
			return s
		}
	}
	return ScenarioReport{}
}

// A saved attempt counts only if it is what the scenario would do today.
func TestAttemptThatNoLongerFits(t *testing.T) {
	general := Declarations{General: true, UserG: true}
	onlyPHR := Declarations{PHR: true, UserP: true}
	for name, tt := range map[string]struct {
		d         Declarations
		tolerance time.Duration
		a         *Attempt
		fits      bool
	}{
		"as it was":                  {general, time.Minute, attemptOf("S-17", 10*time.Second, &Exchange{Request: General}, &Exchange{Request: General, ForceAuthn: true}), true},
		"other requests":             {onlyPHR, time.Minute, attemptOf("S-17", 10*time.Second, &Exchange{Request: General}, &Exchange{Request: General, ForceAuthn: true}), false},
		"other ForceAuthn":           {general, time.Minute, attemptOf("S-17", 10*time.Second, &Exchange{Request: General}, &Exchange{Request: General}), false},
		"fewer exchanges":            {general, time.Minute, attemptOf("S-17", 0, &Exchange{Request: General}), false},
		"more exchanges":             {general, time.Minute, attemptOf("S-03", time.Hour, &Exchange{Request: General}, &Exchange{Request: General}), false},
		"the wait is enough":         {general, time.Minute, attemptOf("S-10", 130*time.Second, &Exchange{Request: None}, &Exchange{Request: General}), true},
		"the wait is too short":      {general, 2 * time.Minute, attemptOf("S-10", 130*time.Second, &Exchange{Request: None}, &Exchange{Request: General}), false},
		"the second has not started": {general, 2 * time.Minute, &Attempt{Scenario: "S-10", Exchanges: []*Exchange{{Request: None, Sent: start, Received: start}, {Request: General}}}, true},
	} {
		t.Run(name, func(t *testing.T) {
			s := result(NewReport(Settings{Declarations: tt.d, Tolerance: tt.tolerance}, "idp", []*Attempt{tt.a}, start), tt.a.Scenario)
			asks := strings.Contains(strings.Join(s.NotJudged, " "), "repeat the scenario")
			if s.Stale == tt.fits || asks == tt.fits || (len(s.Exchanges) > 0) != tt.fits || (s.Attempts == 1) != tt.fits || !tt.fits && len(s.Verdicts) > 0 {
				t.Errorf("%+v", s)
			}
		})
	}
}

// An earlier attempt was replaced by the tester, so it does not come back.
func TestTheLastAttemptDecidesIfItFits(t *testing.T) {
	c := Settings{Declarations: Declarations{General: true, UserG: true}, Tolerance: time.Minute}
	good := func() *Attempt { return attemptOf("S-03", 0, &Exchange{Request: General}) }
	bad := attemptOf("S-03", 0, &Exchange{Request: PHR})
	if s := result(NewReport(c, "idp", []*Attempt{good(), bad}, start), "S-03"); s.Attempts != 0 || len(s.Exchanges) > 0 {
		t.Errorf("the last does not fit: %+v", s)
	}
	if s := result(NewReport(c, "idp", []*Attempt{bad, good()}, start), "S-03"); s.Attempts != 1 || len(s.Verdicts) == 0 {
		t.Errorf("repeated: %+v", s)
	}
}

// The declarations that an attempt needs may be withdrawn later: then it does not count either.
func TestAttemptWithoutItsDeclarations(t *testing.T) {
	a := attemptOf("S-03", 0, &Exchange{Request: General})
	if s := result(NewReport(Settings{Tolerance: time.Minute}, "idp", []*Attempt{a}, start), "S-03"); !s.Stale || len(s.Verdicts) > 0 {
		t.Errorf("%+v", s)
	}
	r := NewReport(Settings{Tolerance: time.Minute}, "idp", nil, start)
	for _, s := range r.Scenarios {
		if s.Stale {
			t.Errorf("%s never ran", s.ID)
		}
	}
	if b, err := json.Marshal(r); err != nil || strings.Contains(strings.ToLower(string(b)), "stale") {
		t.Errorf("the JSON of the report changed: %v", err)
	}
}

func TestSettled(t *testing.T) {
	yes, no := true, false
	response, refused := &Observation{Status: StatusSuccess}, &Observation{Refusal: "wrong audience"}
	for name, tt := range map[string]struct {
		x    Exchange
		want bool
	}{
		"not started":                            {Exchange{}, false},
		"waiting":                                {Exchange{Sent: start}, false},
		"response without answers":               {Exchange{Sent: start, Response: response}, false},
		"response with answers":                  {Exchange{Sent: start, Response: response, Answers: &Answers{}}, true},
		"answers from before the response":       {Exchange{Sent: start, Response: response, Answers: &Answers{StillTrying: &yes}}, false},
		"refused with answers":                   {Exchange{Sent: start, Response: refused, Answers: &Answers{}}, false},
		"still trying":                           {Exchange{Sent: start, Answers: &Answers{StillTrying: &yes}}, false},
		"abandoned":                              {Exchange{Sent: start, Answers: &Answers{StillTrying: &no, WayOut: &no}}, true},
		"abandoned after a message that is junk": {Exchange{Sent: start, Response: refused, Answers: &Answers{StillTrying: &no, WayOut: &no}}, true},
	} {
		if got := tt.x.Settled(); got != tt.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
