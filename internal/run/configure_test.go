package run

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/fakeidp"
	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/suite"
)

const otherIdP = "https://other.example.org/idp"

func newOtherIdP() *fakeidp.IdP {
	idp := newIdP()
	idp.Entity = otherIdP
	idp.UseAnotherKey()
	return idp
}

func configure(rs *Reports, s Setup) (string, error) {
	_, open := rs.Setup()
	return rs.Configure(s, open)
}

func TestConfigureAReportThatIsNoLongerOpen(t *testing.T) {
	idp := newIdP()
	rs := reports(t, t.TempDir(), minute, idp, entity, acs)
	setup, open := rs.Setup()
	r, err := rs.New()
	if err != nil {
		t.Fatal(err)
	}
	setup.Settings.Tolerance = time.Second
	if _, err := rs.Configure(setup, open); !errors.Is(err, ErrState) {
		t.Errorf("%v", err)
	}
	if now, _ := rs.Current(); now != r || now.Settings().Tolerance != time.Minute {
		t.Error("the report changed")
	}
}

// Each report goes on with its own IdP, whatever the last configuration is.
func TestReportsOfTwoIdPs(t *testing.T) {
	a, b, dir := newIdP(), newOtherIdP(), t.TempDir()
	rs := reports(t, dir, minute, a, entity, acs)
	first, err := rs.New()
	if err != nil {
		t.Fatal(err)
	}
	drive(t, first, a, "S-04", tester{})
	second := setupOf(t, suite.Settings{Declarations: noPHR, Tolerance: 30 * time.Second}, b, entity, acs)
	second.Source = "https://other.example.org/metadata"
	if closed, err := configure(rs, second); err != nil || closed != first.ID() {
		t.Fatalf("%q %v", closed, err)
	}
	if r, open := rs.Current(); open || r.Report().IdP != otherIdP {
		t.Error("the report of the other IdP is still open")
	}
	if _, err := first.Start("S-04"); !errors.Is(err, ErrClosed) {
		t.Errorf("%v", err)
	}
	r, err := rs.New()
	if err != nil {
		t.Fatal(err)
	}
	drive(t, r, b, "S-04", tester{})

	for range 2 {
		rs = reports(t, dir, minute, a, entity, acs) // the last one is of the first IdP
		for id, want := range map[string]struct {
			idp    *fakeidp.IdP
			setup  Setup
			entity string
		}{first.ID(): {a, Setup{Settings: minute}, fakeidp.EntityID}, r.ID(): {b, second, otherIdP}} {
			got, err := rs.Continue(id)
			if err != nil {
				t.Fatal(err)
			}
			setup, open := rs.Setup()
			if open != id || setup.Settings.Declarations != want.setup.Settings.Declarations || setup.Settings.Tolerance != want.setup.Settings.Tolerance ||
				setup.Source != want.setup.Source || got.Report().IdP != want.entity {
				t.Errorf("%s: %q %+v", want.entity, open, setup)
			}
			want.idp.FreshBrowser()
			if s := drive(t, got, want.idp, "S-04", tester{}); len(s.Verdicts) == 0 || len(s.NotJudged) > 0 || got.Report().HasNotMet {
				t.Errorf("%s: %+v", want.entity, s)
			}
		}
		if n, err := rs.New(); err != nil || n.Report().IdP != fakeidp.EntityID {
			t.Errorf("a new report starts from the last configuration: %v", err)
		}
	}
	list, err := rs.List()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range list {
		if s.Problem != "" {
			t.Errorf("%+v", s)
		}
	}
}

func TestNotConfigured(t *testing.T) {
	idp, dir := newIdP(), t.TempDir()
	rs := NewReports(dir, setupOf(t, suite.Settings{}, nil, entity, acs), idp.Clock.Now)
	if _, err := rs.New(); !errors.Is(err, ErrNoIdP) || !errors.Is(err, ErrState) {
		t.Errorf("new: %v", err)
	}
	if _, _, err := rs.Start("S-04"); !errors.Is(err, ErrNoIdP) {
		t.Errorf("start: %v", err)
	}
	if r, open := rs.Current(); open || r.Report().IdP != "" {
		t.Error("there is an IdP")
	}
	if _, err := configure(rs, setupOf(t, minute, idp, entity, acs)); err != nil {
		t.Fatal(err)
	}
	r, _, err := rs.Start("S-04")
	if err != nil {
		t.Fatal(err)
	}
	rs = NewReports(dir, setupOf(t, suite.Settings{}, nil, entity, acs), idp.Clock.Now)
	if _, err := rs.Continue(r.ID()); err != nil {
		t.Errorf("a saved report needs no other configuration: %v", err)
	}
}

func TestConfigureThatCannotBeSaved(t *testing.T) {
	idp, dir := newIdP(), filepath.Join(t.TempDir(), "runs")
	rs := reports(t, dir, minute, idp, entity, acs)
	r, _, err := rs.Start("S-04")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(dir, dir+"-moved"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := configure(rs, setupOf(t, suite.Settings{Declarations: onlyPH, Tolerance: time.Second}, idp, entity, acs)); err == nil {
		t.Fatal("saved")
	}
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if now, open := rs.Current(); !open || now != r || now.Settings().Declarations != all {
		t.Error("the open report changed")
	}
	if s, _ := rs.Setup(); s.Settings.Declarations != all {
		t.Error("the configuration changed")
	}
	if _, err := r.Start("S-04"); err != nil {
		t.Errorf("the report goes on: %v", err)
	}
}

// Files of version 1 have no metadata.
func TestPreviousFormat(t *testing.T) {
	idp, dir := newIdP(), t.TempDir()
	r, err := reports(t, dir, minute, idp, entity, acs).New()
	if err != nil {
		t.Fatal(err)
	}
	drive(t, r, idp, "S-04", tester{})
	file := filepath.Join(dir, r.ID()+".json")
	b, _ := os.ReadFile(file)
	var old map[string]any
	_ = json.Unmarshal(b, &old)
	for _, k := range []string{"idp_metadata", "idp_metadata_xml", "sign_requests"} {
		delete(old, k)
	}
	old["version"] = 1
	b, _ = json.Marshal(old)
	if err := os.WriteFile(file, b, 0o600); err != nil {
		t.Fatal(err)
	}

	rs := reports(t, dir, minute, newOtherIdP(), entity, acs)
	if s := only(t, rs); !strings.Contains(s.Problem, "earlier version") || !strings.Contains(s.Problem, fakeidp.EntityID) {
		t.Errorf("%+v", s)
	}
	if _, err := rs.Continue(r.ID()); !errors.Is(err, ErrState) {
		t.Errorf("%v", err)
	}
	rs = reports(t, dir, suite.Settings{Declarations: onlyPH, Tolerance: time.Second}, idp, entity, acs)
	got, err := rs.Continue(r.ID())
	if err != nil {
		t.Fatal(err)
	}
	if s := scenario(got.Report(), "S-04"); s.Attempts != 1 || len(s.Verdicts) == 0 {
		t.Errorf("its own declarations count: %+v", s)
	}
	drive(t, got, idp, "S-03", tester{})
	rs = reports(t, dir, minute, newOtherIdP(), entity, acs)
	if _, err := rs.Continue(r.ID()); err != nil {
		t.Errorf("once changed, it has the metadata: %v", err)
	}
}

// A response that is being read when the configuration changes is read again with the new one.
func TestConfigureWhileReading(t *testing.T) {
	idp := newIdP()
	rs := reports(t, t.TempDir(), minute, idp, entity, acs)
	r, a, err := rs.Start("S-04")
	if err != nil {
		t.Fatal(err)
	}
	id := a.Exchanges[0].ID
	req, err := r.Begin(id)
	if err != nil {
		t.Fatal(err)
	}
	_, msg, _ := idp.SignIn(req.Redirect, []suite.Factor{suite.Password}, 0)
	read, changed := r.read, false
	r.read = func(encoded, requestID string, now time.Time) *suite.Observation {
		changed = true
		if _, err := configure(rs, setupOf(t, suite.Settings{Declarations: all, Tolerance: time.Second}, idp, entity, acs)); err != nil {
			t.Error(err)
		}
		return read(encoded, requestID, now)
	}
	if err := rs.With(id, func(r *Run) error {
		_, why, err := r.Receive(id, msg)
		if why != "" {
			t.Error(why)
		}
		return err
	}); err != nil || !changed {
		t.Errorf("%v %v", changed, err)
	}
	now, _ := rs.Current()
	if x, _, _ := now.Exchange(id); !x.Answered() || now.Settings().Tolerance != time.Second {
		t.Errorf("%+v", x)
	}
}

func TestConfigureDuringRequests(t *testing.T) {
	idp := newIdP()
	rs := reports(t, t.TempDir(), minute, idp, entity, acs)
	setups := []Setup{setupOf(t, minute, idp, entity, acs), setupOf(t, suite.Settings{Declarations: onlyPH, Tolerance: time.Second}, idp, entity, acs)}
	if _, err := rs.New(); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	do := func(f func(i int) error) {
		wg.Go(func() {
			for i := range 20 {
				if err := f(i); err != nil {
					t.Error(err)
				}
			}
		})
	}
	do(func(i int) error { _, err := configure(rs, setups[i%2]); return err })
	do(func(int) error {
		_, a, err := rs.Start("S-06") // in both declarations
		if err != nil {
			return err
		}
		id := a.Exchanges[0].ID
		if err := rs.With(id, func(r *Run) error { _, err := r.Begin(id); return err }); err != nil {
			return err
		}
		yes := true
		return rs.With(id, func(r *Run) error { return r.Answer(id, suite.Answers{Asked: []suite.Factor{}, StillTrying: &yes}) })
	})
	do(func(int) error {
		r, _ := rs.Current()
		if rep := r.Report(); rep.Declarations != r.Settings().Declarations {
			return fmt.Errorf("a mixture of settings")
		}
		_, err := rs.List()
		return err
	})
	wg.Wait()
	r, _ := rs.Current()
	if s := scenario(r.Report(), "S-06"); s.Attempts != 20 {
		t.Errorf("attempts lost: %d", s.Attempts)
	}
}
