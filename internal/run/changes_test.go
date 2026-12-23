package run

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/crewjam/saml/samlsp"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/fakeidp"
	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/suite"
)

func happened(c <-chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}

func TestEveryChangeIsAnnounced(t *testing.T) {
	idp, dir := newIdP(), t.TempDir()
	rs := reports(t, dir, minute, idp, entity, acs)
	announces := func(name string, want uint64, f func()) {
		t.Helper()
		before, next := rs.Changes()
		f()
		if after, _ := rs.Changes(); after-before != want || happened(next) != (want > 0) {
			t.Errorf("%s: announced %d times, want %d", name, after-before, want)
		}
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	var r *Run
	var id, msg string
	announces("new report", 1, func() {
		var err error
		r, err = rs.New()
		must(err)
	})
	first := r.ID()
	announces("attempt", 1, func() {
		_, a, err := rs.Start("S-03")
		must(err)
		id = a.Exchanges[0].ID
	})
	announces("request", 1, func() {
		req, err := r.Begin(id)
		must(err)
		_, msg, _ = idp.SignIn(req.Redirect, suite.Factors, 0)
	})
	announces("refused response", 1, func() {
		_, _, err := r.Receive(id, "bm8=")
		must(err)
	})
	announces("response", 1, func() {
		_, _, err := r.Receive(id, msg)
		must(err)
	})
	announces("answers", 1, func() { must(r.Answer(id, suite.Answers{Asked: []suite.Factor{}})) })
	announces("reading", 0, func() { r.Report() })
	announces("invalid answers", 0, func() { _ = r.Answer(id, suite.Answers{}) })
	announces("attempt, request and restart", 3, func() {
		_, a, err := rs.Start("S-04")
		must(err)
		_, err = r.Begin(a.Exchanges[0].ID)
		must(err)
		_, next := rs.Changes()
		must(r.Restart(a.Exchanges[0].ID))
		if !happened(next) {
			t.Error("the restart itself is not announced")
		}
	})
	announces("manual check", 1, func() { must(rs.Declare("", "R-3.1-a", yes(""))) })
	announces("reset", 1, func() { must(r.Reset()) })
	announces("another report", 1, func() {
		_, err := rs.New()
		must(err)
	})
	announces("continue", 1, func() {
		_, err := rs.Continue(first)
		must(err)
	})
	announces("continue the open one", 0, func() {
		_, err := rs.Continue(first)
		must(err)
	})
	configure := func(setup Setup) {
		_, open := rs.Setup()
		_, err := rs.Configure(setup, open)
		must(err)
	}
	same, _ := rs.Setup()
	same.Settings.Tolerance = time.Second
	announces("settings of the open report", 1, func() { configure(same) })
	announces("a change in the report after them", 1, func() {
		_, _, err := rs.Start("S-03")
		must(err)
	})
	other := same
	md := strings.Replace(string(idp.Metadata()), fakeidp.EntityID, "https://other.example.org/idp", 1)
	e, err := samlsp.ParseMetadata([]byte(md))
	must(err)
	other.SP, err = same.SP.With(e, false)
	must(err)
	announces("another IdP, which closes the report", 1, func() { configure(other) })
	announces("settings with no report open", 1, func() { configure(same) })
	_, err = rs.New()
	must(err)
	must(os.RemoveAll(dir))
	must(os.WriteFile(dir, nil, 0o600))
	announces("a change that is not saved", 0, func() {
		if _, _, err := rs.Start("S-03"); err == nil {
			t.Error("saved over a file")
		}
	})
}

func TestFirstAttemptIsAnnouncedOnce(t *testing.T) {
	rs := reports(t, t.TempDir(), minute, newIdP(), entity, acs)
	if _, _, err := rs.Start("S-03"); err != nil {
		t.Fatal(err)
	}
	if n, _ := rs.Changes(); n != 1 {
		t.Errorf("announced %d times", n)
	}
}

// Nobody has to be reading, and many changes are one for who reads late.
func TestChangesDoNotWaitForReaders(t *testing.T) {
	var c changes
	before, next := c.last()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 1000 {
			c.notify()
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("blocked by a reader")
	}
	after, again := c.last()
	if after != before+1000 || !happened(next) || happened(again) {
		t.Errorf("%d to %d", before, after)
	}
}

// Who learns of a change sees it: nothing is announced before it is in place.
func TestChangeIsInPlaceWhenAnnounced(t *testing.T) {
	rs := reports(t, t.TempDir(), minute, newIdP(), entity, acs)
	if _, err := rs.New(); err != nil {
		t.Fatal(err)
	}
	for range 20 {
		_, next := rs.Changes()
		seen := make(chan int, 1)
		go func() {
			<-next
			r, _ := rs.Current()
			seen <- scenario(r.Report(), "S-03").Attempts
		}()
		r, _ := rs.Current()
		want := scenario(r.Report(), "S-03").Attempts + 1
		if _, _, err := rs.Start("S-03"); err != nil {
			t.Fatal(err)
		}
		if got := <-seen; got != want {
			t.Fatalf("%d attempts, want %d", got, want)
		}
	}
}
