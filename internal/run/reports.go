package run

import (
	"cmp"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/sp"
	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/suite"
)

// Reports owns the saved reports and which of them is open: one at most, and none at first. It is safe for concurrent use.
type Reports struct {
	dir      string
	settings suite.Settings
	sp       *sp.SP
	idp      string
	now      func() time.Time
	changes  changes

	mu   sync.Mutex
	open *Run
}

// Saved describes a saved report.
type Saved struct {
	ID        string    `json:"id"`
	IdP       string    `json:"idp,omitempty"`
	Created   time.Time `json:"created,omitzero"`
	Updated   time.Time `json:"updated,omitzero"`
	Done      int       `json:"done"`      // scenarios with every exchange answered
	Scenarios int       `json:"scenarios"` // available with exchanges
	Open      bool      `json:"open"`
	Problem   string    `json:"problem,omitempty"` // why it cannot continue
}

// NewReports keeps one file per report in dir, which need not exist yet.
func NewReports(dir string, settings suite.Settings, s *sp.SP, idp string, now func() time.Time) *Reports {
	return &Reports{dir: dir, settings: settings, sp: s, idp: idp, now: now}
}

// Current returns the open report. If there is none, it returns an empty one that is never saved, only to read it.
func (rs *Reports) Current() (r *Run, open bool) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if rs.open == nil {
		return New(rs.settings, rs.sp, rs.idp, rs.now), false
	}
	return rs.open, true
}

// New makes an empty report and opens it.
func (rs *Reports) New() (*Run, error) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	r := rs.fresh()
	if err := r.Reset(); err != nil {
		return nil, err
	}
	rs.change(r)
	return r, nil
}

// Start begins an attempt in the open report, or in a new one if there is none.
func (rs *Reports) Start(scenario string) (*Run, *suite.Attempt, error) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	r := rs.open
	if r == nil {
		r = rs.fresh()
	}
	a, err := r.Start(scenario)
	if err != nil {
		return nil, nil, err
	}
	if rs.open == nil {
		rs.change(r)
	}
	return r, a, nil
}

// Continue opens a saved report.
func (rs *Reports) Continue(id string) (*Run, error) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if rs.open != nil && rs.open.id == id {
		return rs.open, nil
	}
	if !validID.MatchString(id) {
		return nil, fmt.Errorf("report: %w", ErrNotFound)
	}
	f, err := rs.read(id)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("report: %w", ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("the report %s cannot continue: %w: %w", id, err, ErrState)
	}
	r := rs.saved(id, f.Created)
	r.attempts = f.Attempts
	rs.change(r)
	return r, nil
}

// Of returns the open report if it has the exchange. ErrClosed means that a saved one has it.
func (rs *Reports) Of(exchange string) (*Run, error) {
	r, _ := rs.Current()
	if _, _, err := r.Exchange(exchange); !errors.Is(err, ErrNotFound) {
		return r, nil // and it will say what is wrong, if anything
	}
	ids, err := rs.ids()
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		f, err := rs.read(id)
		if f == nil {
			continue
		}
		if a, _ := find(f.Attempts, exchange); a == nil {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("this exchange belongs to the report %s, which cannot continue: %w: %w", id, err, ErrState)
		}
		return nil, fmt.Errorf("this exchange belongs to the report %s of %s: %w", id, f.Created.UTC().Format(time.RFC3339), ErrClosed)
	}
	return nil, fmt.Errorf("exchange: %w", ErrNotFound)
}

// Describe a saved report, even if it cannot continue.
func (rs *Reports) Describe(id string) (Saved, error) {
	if !validID.MatchString(id) {
		return Saved{}, fmt.Errorf("report: %w", ErrNotFound)
	}
	current, _ := rs.Current()
	f, err := rs.read(id)
	if errors.Is(err, fs.ErrNotExist) {
		return Saved{}, fmt.Errorf("report: %w", ErrNotFound)
	}
	s := Saved{ID: id, Open: current.id == id}
	if f != nil {
		s.IdP, s.Created, s.Updated = f.IdP, f.Created, f.Updated
	}
	if err != nil {
		s.Problem = err.Error()
		return s, nil
	}
	s.Done, s.Scenarios = progress(suite.NewReport(rs.settings, rs.idp, f.Attempts, rs.now()))
	return s, nil
}

// List describes the saved reports, the newest first.
func (rs *Reports) List() ([]Saved, error) {
	ids, err := rs.ids()
	if err != nil {
		return nil, err
	}
	out := []Saved{}
	for _, id := range ids {
		if s, err := rs.Describe(id); err == nil { // otherwise it was deleted meanwhile
			out = append(out, s)
		}
	}
	slices.SortFunc(out, func(a, b Saved) int { return cmp.Or(b.Created.Compare(a.Created), strings.Compare(a.ID, b.ID)) })
	return out, nil
}

func (rs *Reports) ids() ([]string, error) {
	files, err := os.ReadDir(rs.dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	var ids []string
	for _, f := range files {
		if id, ok := strings.CutSuffix(f.Name(), extension); ok && validID.MatchString(id) {
			ids = append(ids, id)
		}
	}
	return ids, nil
}

func (rs *Reports) path(id string) string { return filepath.Join(rs.dir, id+extension) }

// read returns the file and why it cannot continue, if so. A file that cannot be read is nil.
func (rs *Reports) read(id string) (*savedFile, error) {
	f, err := readFile(rs.path(id))
	switch {
	case err != nil:
		return nil, err
	case f.SP != rs.sp.EntityID():
		return f, fmt.Errorf("the entity ID of the SP was %s and is now %s", f.SP, rs.sp.EntityID())
	case f.ACS != rs.sp.ACS():
		return f, fmt.Errorf("the SP received the responses in %s and now in %s", f.ACS, rs.sp.ACS())
	case f.IdP != rs.idp:
		return f, fmt.Errorf("the IdP was %s and is now %s", f.IdP, rs.idp)
	}
	return f, nil
}

func (rs *Reports) fresh() *Run {
	now, b := rs.now().Round(0), make([]byte, 4)
	_, _ = rand.Read(b) // never fails
	return rs.saved(now.UTC().Format("20060102-150405-")+hex.EncodeToString(b), now)
}

// saved returns an empty run whose changes all go to its file.
func (rs *Reports) saved(id string, created time.Time) *Run {
	r := New(rs.settings, rs.sp, rs.idp, rs.now)
	r.id, r.changed = id, rs.changes.notify
	r.save = func(attempts []*suite.Attempt) error {
		return writeFile(rs.path(id), &savedFile{
			Version: version, Created: created, Updated: r.now(), IdP: r.idp, SP: rs.sp.EntityID(), ACS: rs.sp.ACS(),
			Declarations: r.settings.Declarations, Tolerance: r.settings.Tolerance.String(), Attempts: attempts,
		})
	}
	return r
}

// change opens a report and closes the previous one, which no longer changes even if somebody still holds it.
func (rs *Reports) change(r *Run) {
	if rs.open != nil {
		rs.open.close()
	}
	rs.open = r
	rs.changes.notify()
}

func progress(rep *suite.Report) (done, total int) {
	for _, s := range rep.Scenarios {
		if len(s.Missing) > 0 || len(suite.Find(s.ID).Steps) == 0 {
			continue
		}
		total++
		if complete(s.Exchanges) {
			done++
		}
	}
	return done, total
}

func complete(xs []*suite.Exchange) bool {
	for _, x := range xs {
		if !x.Finished() || x.Answers == nil {
			return false
		}
		if x.Answers.Abandoned() {
			return true // there is no next exchange
		}
	}
	return len(xs) > 0
}
