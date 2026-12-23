package run

import (
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crewjam/saml/samlsp"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/fakeidp"
	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/sp"
	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/suite"
)

var minute = suite.Settings{Declarations: all, Tolerance: time.Minute}

// reports starts the suite again over the same directory.
func reports(t *testing.T, dir string, settings suite.Settings, idp *fakeidp.IdP, spEntity, spACS string) *Reports {
	t.Helper()
	return NewReports(dir, setupOf(t, settings, idp, spEntity, spACS), idp.Clock.Now)
}

// setupOf an IdP, or of none if idp is nil.
func setupOf(t *testing.T, settings suite.Settings, idp *fakeidp.IdP, spEntity, spACS string) Setup {
	t.Helper()
	u, _ := url.Parse(spACS)
	key, cert := spPair()
	o := sp.Options{EntityID: spEntity, ACS: *u, Key: key, Certificate: cert}
	if idp != nil {
		md, err := samlsp.ParseMetadata(idp.Metadata())
		if err != nil {
			t.Fatal(err)
		}
		o.IdP = md
	}
	s, err := sp.New(o)
	if err != nil {
		t.Fatal(err)
	}
	return Setup{Settings: settings, SP: s}
}

func newIdP() *fakeidp.IdP {
	return fakeidp.New(fakeidp.NewClock(time.Date(2026, 1, 2, 3, 4, 5, 6789, time.UTC)), entity, acs)
}

func only(t *testing.T, rs *Reports) Saved {
	t.Helper()
	list, err := rs.List()
	if err != nil || len(list) != 1 {
		t.Fatalf("%v %+v", err, list)
	}
	return list[0]
}

func asJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Stopping the suite at any point of an exchange changes nothing in the report.
func TestContinueInEachPhase(t *testing.T) {
	phases := []string{"not started", "waiting", "refused", "received", "answered"}
	for _, breach := range []bool{false, true} {
		for phase, name := range phases {
			t.Run(name, func(t *testing.T) {
				idp, dir := newIdP(), filepath.Join(t.TempDir(), "runs")
				if breach {
					idp.Decide = later(-time.Hour)
				}
				rs := reports(t, dir, minute, idp, entity, acs)
				r, a, err := rs.Start("S-14")
				if err != nil {
					t.Fatal(err)
				}
				restart := func(at int) {
					if at != phase {
						return
					}
					before := asJSON(t, r.Report())
					rs = reports(t, dir, minute, idp, entity, acs)
					if _, open := rs.Current(); open {
						t.Error("a report is open and nobody chose it")
					}
					if r, err = rs.Continue(only(t, rs).ID); err != nil {
						t.Fatal(err)
					}
					if after := asJSON(t, r.Report()); after != before {
						t.Errorf("the report changed:\n%s\n%s", before, after)
					}
				}
				for i, x := range a.Exchanges {
					idp.Clock.Advance(time.Duration(i) * 10 * time.Second)
					restart(0)
					req, err := r.Begin(x.ID)
					if err != nil {
						t.Fatal(err)
					}
					restart(1)
					login, msg, relay := idp.SignIn(req.Redirect, []suite.Factor{suite.Password, suite.SecondFactor}, 0)
					if _, why, err := r.Receive(relay, "bm8="); err != nil || why == "" {
						t.Fatalf("%q %v", why, err)
					}
					restart(2)
					if _, why, err := r.Receive(relay, msg); err != nil || why != "" {
						t.Fatalf("%q %v", why, err)
					}
					restart(3)
					if err := r.Answer(x.ID, suite.Answers{Asked: append([]suite.Factor{}, login.Asked...), Completed: login.Completed}); err != nil {
						t.Fatal(err)
					}
					restart(4)
				}
				rep := r.Report()
				if s := scenario(rep, "S-14"); (rep.Summary[suite.Departs] > 0) != breach || len(s.NotJudged) > 0 {
					t.Errorf("%v %+v", rep.Summary, s)
				}
			})
		}
	}
}

// Answers from before the response are not judged, also in a report loaded from disk, until they are confirmed.
func TestEarlyAnswersInASavedReport(t *testing.T) {
	idp, dir, yes := newIdP(), t.TempDir(), true
	r, a, err := reports(t, dir, minute, idp, entity, acs).Start("S-03")
	if err != nil {
		t.Fatal(err)
	}
	id := a.Exchanges[0].ID
	req, err := r.Begin(id)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Answer(id, suite.Answers{Asked: []suite.Factor{suite.Password}, Completed: []suite.Factor{suite.Password}, StillTrying: &yes}); err != nil {
		t.Fatal(err)
	}
	login, msg, relay := idp.SignIn(req.Redirect, []suite.Factor{suite.Password, suite.SecondFactor}, 0)
	if _, why, err := r.Receive(relay, msg); err != nil || why != "" {
		t.Fatalf("%q %v", why, err)
	}
	rs := reports(t, dir, minute, idp, entity, acs)
	saved := only(t, rs)
	if r, err = rs.Continue(saved.ID); err != nil {
		t.Fatal(err)
	}
	if s := scenario(r.Report(), "S-03"); saved.Done != 0 || len(s.Verdicts) > 0 || len(s.NotJudged) != 1 || !strings.Contains(s.NotJudged[0], "confirm or correct") {
		t.Errorf("done %d, %+v", saved.Done, s)
	}
	// A form from before the response, sent after it: whatever it says of Q-2, nobody has confirmed it.
	no := false
	for _, late := range []suite.Answers{{StillTrying: &yes}, {StillTrying: &no, WayOut: &no}, {WayOut: &no}} {
		late.Asked, late.Completed = []suite.Factor{suite.Password}, []suite.Factor{suite.Password}
		if err := r.Answer(id, late); err != nil {
			t.Fatal(err)
		}
		if s := scenario(r.Report(), "S-03"); only(t, rs).Done != 0 || len(s.Verdicts) > 0 || !strings.Contains(strings.Join(s.NotJudged, " "), "confirm or correct") {
			t.Errorf("late answers were taken as final: %+v", s)
		}
	}
	if err := r.Answer(id, suite.Answers{Asked: login.Asked, Completed: login.Completed}); err != nil {
		t.Fatal(err)
	}
	if s := scenario(r.Report(), "S-03"); only(t, rs).Done != 1 || outcomes(s)["R-4.2.2.1-a"] != suite.Met || len(s.NotJudged) > 0 {
		t.Errorf("confirmed: %+v", s)
	}
}

func TestNewReportKeepsTheOthers(t *testing.T) {
	idp, dir := newIdP(), filepath.Join(t.TempDir(), "runs")
	rs := reports(t, dir, minute, idp, entity, acs)
	if list, err := rs.List(); err != nil || len(list) != 0 {
		t.Errorf("no directory yet: %v %v", list, err)
	}
	first, err := rs.New()
	if err != nil {
		t.Fatal(err)
	}
	drive(t, first, idp, "S-04", tester{})
	idp.Clock.Advance(time.Minute)
	second, err := rs.New()
	if err != nil {
		t.Fatal(err)
	}
	if r, open := rs.Current(); !open || r != second || scenario(r.Report(), "S-04").Attempts != 0 {
		t.Error("the new report is not open or not empty")
	}
	list, err := rs.List()
	if err != nil || len(list) != 2 {
		t.Fatalf("%v %+v", err, list)
	}
	n, o := list[0], list[1] // the newest first
	if n.ID != second.ID() || !n.Open || n.Done != 0 || n.Scenarios != 20 || n.IdP != fakeidp.EntityID {
		t.Errorf("the new one: %+v", n)
	}
	if o.ID != first.ID() || o.Open || o.Done != 1 || o.Problem != "" || !o.Created.Before(n.Created) || o.Updated.Before(o.Created) {
		t.Errorf("the old one: %+v", o)
	}
	if _, err := first.Start("S-04"); !errors.Is(err, ErrClosed) {
		t.Errorf("a report that is no longer open changes: %v", err)
	}
	if r, err := rs.Continue(second.ID()); err != nil || r != second {
		t.Errorf("continue the open one: %v", err)
	}
	st, err := os.Stat(filepath.Join(dir, second.ID()+".json"))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("%v %v", st.Mode(), err)
	}
	if st, err = os.Stat(dir); err != nil || st.Mode().Perm() != 0o700 {
		t.Errorf("%v %v", st.Mode(), err)
	}
	if files, _ := os.ReadDir(dir); len(files) != 2 {
		t.Errorf("temporary files left: %v", files)
	}
}

func TestFirstAttemptMakesTheReport(t *testing.T) {
	idp := newIdP()
	rs := reports(t, t.TempDir(), minute, idp, entity, acs)
	for _, bad := range []string{"S-99", "S-01"} {
		if _, _, err := rs.Start(bad); err == nil {
			t.Errorf("%s started", bad)
		}
	}
	if list, _ := rs.List(); len(list) != 0 {
		t.Errorf("a scenario that cannot start left a report: %+v", list)
	}
	r, _, err := rs.Start("S-03")
	if err != nil {
		t.Fatal(err)
	}
	if again, _, err := rs.Start("S-04"); err != nil || again != r {
		t.Errorf("the second attempt is not in the same report: %v", err)
	}
	if s := only(t, rs); !s.Open || s.ID != r.ID() {
		t.Errorf("%+v", s)
	}
}

func TestReportThatCannotBeWritten(t *testing.T) {
	idp := newIdP()
	file := filepath.Join(t.TempDir(), "runs")
	if err := os.WriteFile(file, nil, 0o600); err != nil { // not a directory
		t.Fatal(err)
	}
	rs := reports(t, file, minute, idp, entity, acs)
	if _, err := rs.New(); err == nil {
		t.Error("new")
	}
	if _, _, err := rs.Start("S-03"); err == nil {
		t.Error("start")
	}
	if _, open := rs.Current(); open {
		t.Error("a report that was not saved is open")
	}
}

// The request of a login that nobody could record never leaves.
func TestDirectoryLostDuringTheRun(t *testing.T) {
	idp, dir := newIdP(), filepath.Join(t.TempDir(), "runs")
	rs := reports(t, dir, minute, idp, entity, acs)
	r, a, err := rs.Start("S-03")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(dir, dir+"-moved"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if req, err := r.Begin(a.Exchanges[0].ID); err == nil || req != nil {
		t.Errorf("%v %v", req, err)
	}
	if x, _, _ := r.Exchange(a.Exchanges[0].ID); !x.Sent.IsZero() {
		t.Error("it is waiting for a response to nothing")
	}
}

func TestReportsThatCannotContinue(t *testing.T) {
	idp := newIdP()
	other := newIdP()
	var saved map[string]any
	edit := func(f func()) func([]byte) []byte {
		return func(b []byte) []byte {
			saved = map[string]any{}
			_ = json.Unmarshal(b, &saved)
			f()
			b, _ = json.Marshal(saved)
			return b
		}
	}
	for name, tt := range map[string]struct {
		change     func([]byte) []byte
		entity, to string
		why        string
	}{
		"corrupt":         {change: func(b []byte) []byte { return b[:len(b)/2] }, why: "damaged"},
		"empty":           {change: func([]byte) []byte { return nil }, why: "damaged"},
		"null exchange":   {change: edit(func() { saved["attempts"] = []any{map[string]any{"scenario": "S-03", "exchanges": []any{nil}}} }), why: "damaged"},
		"null attempt":    {change: edit(func() { saved["attempts"] = []any{nil} }), why: "damaged"},
		"unknown check":   {change: edit(func() { saved["manual_checks"] = map[string]any{"R-9.9-a": map[string]any{"answer": "yes"}} }), why: "damaged"},
		"invalid answer":  {change: edit(func() { saved["manual_checks"] = map[string]any{"R-3.1-a": map[string]any{"answer": "met"}} }), why: "damaged"},
		"other version":   {change: edit(func() { saved["version"] = 99; saved["attempts"] = "another format" }), why: "version"},
		"no version":      {change: func([]byte) []byte { return []byte("{}") }, why: "version"},
		"other IdP":       {change: edit(func() { saved["idp"] = "https://other.example.org" }), why: "https://other.example.org"},
		"the SP changed":  {entity: "https://sp.example.org/new", why: "entity ID"},
		"the ACS changed": {to: "https://sp.example.org:8443/saml/acs", why: "https://sp.example.org/saml/acs"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			r, a, err := reports(t, dir, minute, idp, entity, acs).Start("S-03")
			if err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(dir, r.ID()+".json")
			before, _ := os.ReadFile(file)
			if tt.change != nil {
				before = tt.change(before)
				if err := os.WriteFile(file, before, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			e, u := entity, acs
			if tt.entity != "" {
				e = tt.entity
			}
			if tt.to != "" {
				u = tt.to
			}
			rs := reports(t, dir, minute, other, e, u)
			if s := only(t, rs); s.ID != r.ID() || !strings.Contains(s.Problem, tt.why) {
				t.Errorf("%+v", s)
			}
			if _, err := rs.Continue(r.ID()); !errors.Is(err, ErrState) || !strings.Contains(err.Error(), tt.why) {
				t.Errorf("continue: %v", err)
			}
			if _, open := rs.Current(); open {
				t.Error("it is open")
			}
			if _, err := rs.Of(a.Exchanges[0].ID); err == nil || errors.Is(err, ErrClosed) {
				t.Errorf("nothing to continue for its exchanges: %v", err)
			}
			if _, err := rs.New(); err != nil {
				t.Error(err)
			}
			if after, _ := os.ReadFile(file); string(after) != string(before) {
				t.Error("the file changed")
			}
		})
	}
}

func TestIDIsNotAPath(t *testing.T) {
	root := t.TempDir()
	idp, dir := newIdP(), filepath.Join(root, "runs")
	rs := reports(t, dir, minute, idp, entity, acs)
	r, err := rs.New()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, r.ID()+".json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "outside.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"../outside", "..", "", ".", "/etc/passwd", filepath.Join(root, "outside"), `..\outside`, r.ID() + "/../../outside", "missing", r.ID() + "\x00"} {
		if _, err := rs.Continue(id); !errors.Is(err, ErrNotFound) {
			t.Errorf("%q: %v", id, err)
		}
	}
	if now, open := rs.Current(); !open || now != r {
		t.Error("the open report changed")
	}
}

func TestExchangeOfAReportThatIsNotOpen(t *testing.T) {
	idp, dir := newIdP(), t.TempDir()
	rs := reports(t, dir, minute, idp, entity, acs)
	r, a, err := rs.Start("S-03")
	if err != nil {
		t.Fatal(err)
	}
	id := a.Exchanges[0].ID
	if got, err := rs.Of(id); err != nil || got != r {
		t.Errorf("open: %v", err)
	}
	if _, err := rs.Of("nonsense"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown: %v", err)
	}
	closed := func(rs *Reports) {
		t.Helper()
		if _, err := rs.Of(id); !errors.Is(err, ErrClosed) || !strings.Contains(err.Error(), r.ID()) {
			t.Errorf("closed: %v", err)
		}
	}
	closed(reports(t, dir, minute, idp, entity, acs))
	if _, err := rs.New(); err != nil {
		t.Fatal(err)
	}
	closed(rs)
}

// The verdicts follow the settings of the report, and what does not fit them has to be repeated.
func TestChangeSettings(t *testing.T) {
	idp, dir := newIdP(), t.TempDir()
	rs := reports(t, dir, minute, idp, entity, acs)
	r, err := rs.New()
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"S-10", "S-14", "S-17"} {
		drive(t, r, fakeidp.New(idp.Clock, entity, acs), id, tester{})
	}
	file := filepath.Join(dir, r.ID()+".json")
	ran := func(s suite.Settings) (out string) {
		t.Helper()
		if closed, err := configure(rs, setupOf(t, s, idp, entity, acs)); err != nil || closed != "" {
			t.Fatalf("%q %v", closed, err)
		}
		r, open := rs.Current()
		if !open || r.ID() != only(t, rs).ID || r.Settings().Declarations != s.Declarations {
			t.Fatal("the open report did not change")
		}
		rep := r.Report()
		again := reports(t, dir, minute, idp, entity, acs) // the settings of the file count, not these
		if same, err := again.Continue(r.ID()); err != nil || asJSON(t, same.Report()) != asJSON(t, rep) {
			t.Errorf("continued: %v", err)
		}
		if rep.HasNotMet {
			t.Errorf("%+v: false breaches", s)
		}
		for _, id := range []string{"S-10", "S-14", "S-17"} {
			switch s := scenario(rep, id); {
			case s.Attempts > 0 && len(s.Verdicts) > 0:
				out += id + " "
			case !strings.Contains(strings.Join(s.NotJudged, " "), "repeat the scenario") && len(s.Missing) == 0:
				t.Errorf("%s: nothing says what to do: %+v", id, s)
			}
		}
		return out
	}
	if got := ran(suite.Settings{Declarations: all, Tolerance: 5 * time.Minute}); got != "S-14 S-17 " {
		t.Errorf("longer tolerance: %q", got)
	}
	if got := ran(suite.Settings{Declarations: all, Tolerance: time.Second}); got != "S-10 S-14 S-17 " {
		t.Errorf("shorter tolerance: %q", got)
	}
	if got := ran(suite.Settings{Declarations: onlyPH, Tolerance: time.Minute}); got != "" {
		t.Errorf("only PHR: %q", got)
	}
	r, _ = rs.Current()
	drive(t, r, fakeidp.New(idp.Clock, entity, acs), "S-17", tester{})
	if s := scenario(r.Report(), "S-17"); s.Attempts != 1 || len(s.Verdicts) == 0 {
		t.Errorf("repeated: %+v", s)
	}
	var f savedFile
	b, _ := os.ReadFile(file)
	if err := json.Unmarshal(b, &f); err != nil || len(f.Attempts) != 4 || f.Declarations != onlyPH || f.Tolerance != "1m0s" {
		t.Errorf("the file must keep every attempt and the settings in use: %v %+v", err, f)
	}
	if got := ran(minute); got != "S-10 S-14 " {
		t.Errorf("back to the first settings, S-17 was last run without D-1: %q", got)
	}
}

// A response that is being read when another report opens is not recorded, so it can be sent again.
func TestAnotherReportOpensWhileReading(t *testing.T) {
	idp, dir := newIdP(), t.TempDir()
	rs := reports(t, dir, minute, idp, entity, acs)
	r, a, err := rs.Start("S-03")
	if err != nil {
		t.Fatal(err)
	}
	id := a.Exchanges[0].ID
	req, err := r.Begin(id)
	if err != nil {
		t.Fatal(err)
	}
	_, msg, _ := idp.SignIn(req.Redirect, []suite.Factor{suite.Password, suite.SecondFactor}, 0)
	read := r.read
	r.read = func(encoded, requestID string, now time.Time) *suite.Observation {
		if _, err := rs.New(); err != nil {
			t.Error(err)
		}
		return read(encoded, requestID, now)
	}
	if _, _, err := r.Receive(id, msg); !errors.Is(err, ErrClosed) {
		t.Errorf("%v", err)
	}
	if r, err = rs.Continue(r.ID()); err != nil {
		t.Fatal(err)
	}
	if _, why, err := r.Receive(id, msg); err != nil || why != "" {
		t.Errorf("%q %v", why, err)
	}
}

// A report saved before Q-3 and Q-4 opens. What depends on them waits for the answer, and nothing has to be repeated.
func TestReportFromBeforeTheNewQuestions(t *testing.T) {
	idp, dir := newIdP(), t.TempDir()
	idp.Passwordless = true
	rs := reports(t, dir, minute, idp, entity, acs)
	r, err := rs.New()
	if err != nil {
		t.Fatal(err)
	}
	old := func(_ int, a *suite.Answers) { a.Verification, a.Pause = "", "" }
	drive(t, r, idp, "S-08", tester{do: alone.do, answer: old})
	idp.FreshBrowser()
	drive(t, r, idp, "S-09", tester{answer: old})
	drive(t, r, newIdP(), "S-04", tester{answer: old})
	b, err := os.ReadFile(filepath.Join(dir, r.ID()+".json"))
	if err != nil || strings.Contains(string(b), "user_verification") || strings.Contains(string(b), `"pause"`) {
		t.Fatalf("not an old file: %v", err)
	}

	rs = reports(t, dir, minute, idp, entity, acs)
	if r, err = rs.Continue(r.ID()); err != nil {
		t.Fatal(err)
	}
	if n := only(t, rs).Done; n != 1 {
		t.Errorf("%d done, but two have a question left", n)
	}
	for id, tt := range map[string]struct {
		why, entry string
		answer     suite.Answers
	}{
		"S-08": {"Q-3 not answered", "R-4.2.2.2-a", suite.Answers{Asked: alone.do[0], Completed: alone.do[0], Verification: suite.Verified}},
		"S-09": {"Q-4 not answered", "R-4.2.4-a", suite.Answers{Asked: []suite.Factor{suite.Password, suite.SecondFactor}, Completed: []suite.Factor{suite.Password, suite.SecondFactor}, Pause: suite.PauseBetween}},
	} {
		s := scenario(r.Report(), id)
		if o, ok := outcomes(s)[tt.entry]; ok || !strings.Contains(strings.Join(s.NotJudged, " "), tt.why) {
			t.Errorf("%s: %s %q", id, o, s.NotJudged)
		}
		if err := r.Answer(s.Exchanges[0].ID, tt.answer); err != nil {
			t.Fatal(err)
		}
		if s = scenario(r.Report(), id); outcomes(s)[tt.entry] != suite.Met || len(s.NotJudged) > 0 {
			t.Errorf("%s, answered: %+v", id, s)
		}
	}
	if n := only(t, rs).Done; n != 3 {
		t.Errorf("%d done", n)
	}
}
