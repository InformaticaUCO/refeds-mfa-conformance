package run

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/suite"
)

// If a change cannot be saved, it did not happen.
func TestNothingChangesIfItCannotBeSaved(t *testing.T) {
	full := errors.New("disk full")
	r, idp := setup(t, all)
	var broken bool
	r.save = func(content) error {
		if broken {
			return full
		}
		return nil
	}
	refuses := func(what string, op func() error) {
		t.Helper()
		before, _ := json.Marshal([]any{r.attempts, r.checks})
		broken = true
		err := op()
		broken = false
		if after, _ := json.Marshal([]any{r.attempts, r.checks}); !errors.Is(err, full) || string(after) != string(before) {
			t.Errorf("%s: %v\n%s\n%s", what, err, before, after)
		}
	}
	refuses("start", func() error { _, err := r.Start("S-03"); return err })
	a, err := r.Start("S-03")
	if err != nil {
		t.Fatal(err)
	}
	id := a.Exchanges[0].ID
	refuses("begin", func() error {
		req, err := r.Begin(id)
		if req != nil {
			t.Error("there is a request to send")
		}
		return err
	})
	req, err := r.Begin(id)
	if err != nil {
		t.Fatal(err)
	}
	refuses("restart", func() error { return r.Restart(id) })
	login, msg, _ := idp.SignIn(req.Redirect, []suite.Factor{suite.Password, suite.SecondFactor}, 0)
	refuses("refusal", func() error { _, _, err := r.Receive(id, "bm8="); return err })
	refuses("receive", func() error { _, _, err := r.Receive(id, msg); return err })
	if _, why, err := r.Receive(id, msg); err != nil || why != "" {
		t.Fatalf("the same response, once there is room: %q %v", why, err)
	}
	ans := suite.Answers{Asked: login.Asked, Completed: login.Completed}
	refuses("answer", func() error { return r.Answer(id, ans) })
	if err := r.Answer(id, ans); err != nil {
		t.Fatal(err)
	}
	refuses("check", func() error { return r.Declare("R-3.1-a", yes("")) })
	refuses("reset", r.Reset)
}

// An exchange of an attempt that no longer fits has no step to follow.
func TestExchangeThatNoLongerFits(t *testing.T) {
	r, _ := setup(t, all)
	id, next, _ := begin(t, r, "S-17")
	no := false
	for name, d := range map[string]suite.Declarations{"other requests": onlyPH, "not available": {}} {
		r.settings.Declarations = d
		_, _, err := r.Exchange(next)
		_, errBegin := r.Begin(next)
		_, _, errReceive := r.Receive(id, "bm8=")
		for _, err := range []error{err, errBegin, errReceive, r.Restart(id), r.Answer(id, suite.Answers{Asked: []suite.Factor{}, StillTrying: &no, WayOut: &no})} {
			if !errors.Is(err, ErrState) {
				t.Errorf("%s: %v", name, err)
			}
		}
	}
	r.settings.Declarations = all
	if err := r.Restart(id); err != nil {
		t.Errorf("it fits again: %v", err)
	}
}

func TestTimesHaveNoMonotonicClock(t *testing.T) {
	r, _ := setup(t, all)
	r = New(r.settings, r.sp, "idp", time.Now)
	id, _, _ := begin(t, r, "S-03")
	if x, _, _ := r.Exchange(id); x.Sent != x.Sent.Round(0) {
		t.Error("a saved run would measure other times")
	}
}

func TestRestartIsSaved(t *testing.T) {
	idp, dir := newIdP(), t.TempDir()
	r, a, err := reports(t, dir, minute, idp, entity, acs).Start("S-03")
	if err != nil {
		t.Fatal(err)
	}
	id := a.Exchanges[0].ID
	if _, err := r.Begin(id); err != nil {
		t.Fatal(err)
	}
	if err := r.Restart(id); err != nil {
		t.Fatal(err)
	}
	rs := reports(t, dir, minute, idp, entity, acs)
	if r, err = rs.Continue(only(t, rs).ID); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Begin(id); err != nil {
		t.Fatal(err)
	}
	if x, _, err := r.Exchange(id); err != nil || !x.Restarted {
		t.Errorf("%+v %v", x, err)
	}
}
