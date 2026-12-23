package run

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/suite"
)

func yes(note string) *suite.CheckAnswer {
	return &suite.CheckAnswer{Reply: suite.ReplyYes, Note: note}
}

func declaredIn(r *Run, id string) *suite.Declared { return entryOf(r.Report(), id).Declared }

func TestDeclare(t *testing.T) {
	idp, dir := newIdP(), t.TempDir()
	rs := reports(t, dir, minute, idp, entity, acs)
	if err := rs.Declare("", "R-3.1-a", yes("")); !errors.Is(err, ErrState) {
		t.Errorf("no report is open: %v", err)
	}
	r, err := rs.New()
	if err != nil {
		t.Fatal(err)
	}
	if err := rs.Declare(r.ID(), "R-3.1-a", yes("  the table\r\nof ways in \n")); err != nil {
		t.Fatal(err)
	}
	if d := declaredIn(r, "R-3.1-a"); d == nil || d.Reply != suite.ReplyYes || d.Note != "the table\nof ways in" || !d.At.Equal(idp.Clock.Now()) {
		t.Errorf("%+v", d)
	}
	idp.Clock.Advance(time.Hour)
	if err := rs.Declare(r.ID(), "R-3.1-a", &suite.CheckAnswer{Reply: suite.ReplyNo, Note: "email"}); err != nil {
		t.Fatal(err)
	}
	for name, open := range map[string]func() *Run{
		"changed": func() *Run { return r },
		"after a restart": func() *Run {
			rs = reports(t, dir, minute, idp, entity, acs)
			got, err := rs.Continue(r.ID())
			if err != nil {
				t.Fatal(err)
			}
			return got
		},
		"with other settings": func() *Run {
			if _, err := configure(rs, setupOf(t, suite.Settings{Declarations: onlyPH, Tolerance: time.Second}, idp, entity, acs)); err != nil {
				t.Fatal(err)
			}
			got, _ := rs.Current()
			return got
		},
		"after a reset": func() *Run {
			got, _ := rs.Current()
			if err := got.Reset(); err != nil {
				t.Fatal(err)
			}
			return got
		},
	} {
		if d := declaredIn(open(), "R-3.1-a"); d == nil || d.Reply != suite.ReplyNo || d.Note != "email" || !d.At.Equal(idp.Clock.Now()) {
			t.Errorf("%s: %+v", name, d)
		}
	}
	if info, err := os.Stat(filepath.Join(dir, r.ID()+".json")); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("%v %v", info, err)
	}
	if err := rs.Declare(r.ID(), "R-3.1-a", nil); err != nil {
		t.Fatal(err)
	}
	now, _ := rs.Current()
	if d := declaredIn(now, "R-3.1-a"); d != nil {
		t.Errorf("cleared: %+v", d)
	}
}

func TestDeclareRefuses(t *testing.T) {
	rs := reports(t, t.TempDir(), suite.Settings{Declarations: suite.Declarations{General: true}, Tolerance: time.Minute}, newIdP(), entity, acs)
	old, err := rs.New()
	if err != nil {
		t.Fatal(err)
	}
	r, err := rs.New()
	if err != nil {
		t.Fatal(err)
	}
	n, _ := rs.Changes()
	for name, tt := range map[string]struct {
		report, entry string
		answer        *suite.CheckAnswer
		want          error
	}{
		"another report":   {old.ID(), "R-3.1-a", yes(""), ErrClosed},
		"no such entry":    {r.ID(), "R-9.9-a", yes(""), ErrNotFound},
		"not manual":       {r.ID(), "R-4.1-a", yes(""), ErrNotFound},
		"derived":          {r.ID(), "R-3.4-a", yes(""), ErrNotFound},
		"does not apply":   {r.ID(), "R-3.5-a", yes(""), ErrState},
		"no without why":   {r.ID(), "R-3.1-a", &suite.CheckAnswer{Reply: suite.ReplyNo, Note: " \n"}, ErrInput},
		"unknown answer":   {r.ID(), "R-3.1-a", &suite.CheckAnswer{Reply: "met"}, ErrInput},
		"too long":         {r.ID(), "R-3.1-a", yes(strings.Repeat("a", suite.MaxNote+1)), ErrInput},
		"nothing to clear": {r.ID(), "R-3.1-a", nil, nil},
	} {
		if err := rs.Declare(tt.report, tt.entry, tt.answer); !errors.Is(err, tt.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if after, _ := rs.Changes(); after != n {
		t.Error("something changed")
	}
	if err := rs.Declare("", "R-3.1-a", yes(strings.Repeat("a\r\n", suite.MaxNote/2))); err != nil {
		t.Errorf("a line break is one character: %v", err)
	}
	if after, _ := rs.Changes(); after != n+1 {
		t.Error("the answer is not announced")
	}
}

// A report of version 2, as saved before the manual checks had answers.
func TestFileWithoutChecks(t *testing.T) {
	idp, dir := newIdP(), t.TempDir()
	rs := reports(t, dir, minute, idp, entity, acs)
	r, err := rs.New()
	if err != nil {
		t.Fatal(err)
	}
	drive(t, r, idp, "S-04", tester{})
	file := filepath.Join(dir, r.ID()+".json")
	read := func() (m map[string]any) {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	old := read()
	if _, ok := old["manual_checks"]; ok {
		t.Error("there are no answers yet")
	}
	old["version"] = 2
	b, _ := json.Marshal(old)
	if err := os.WriteFile(file, b, 0o600); err != nil {
		t.Fatal(err)
	}
	rs = reports(t, dir, minute, idp, entity, acs)
	if r, err = rs.Continue(r.ID()); err != nil {
		t.Fatal(err)
	}
	if s := scenario(r.Report(), "S-04"); s.Attempts != 1 || len(s.Verdicts) == 0 {
		t.Errorf("%+v", s)
	}
	if read()["version"] != 2.0 {
		t.Error("reading it changed it")
	}
	if err := rs.Declare(r.ID(), "R-3.1-a", yes("")); err != nil {
		t.Fatal(err)
	}
	if v := read()["version"]; v != 3.0 { // an earlier suite would drop the answers
		t.Errorf("version %v", v)
	}
}
