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

// ErrChanged means that the open report is not the one that the caller expects.
var ErrChanged = fmt.Errorf("another report was opened or closed meanwhile; try again: %w", ErrState)

// Setup is what a report is tested with. It is never changed, only replaced.
type Setup struct {
	Settings suite.Settings
	SP       *sp.SP // and its IdP
	Source   string // address of the metadata of the IdP, if it came from one
}

func (s Setup) run(now func() time.Time) *Run {
	r := New(s.Settings, s.SP, s.SP.IdP(), now)
	r.setup = s
	return r
}

// Reports owns the saved reports and which of them is open: one at most, and none at first. It is safe for concurrent use.
type Reports struct {
	dir     string
	now     func() time.Time
	changes changes

	mu   sync.Mutex
	last Setup // for new reports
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

// NewReports keeps one file per report in dir, which need not exist yet. The SP of last may have no IdP yet.
func NewReports(dir string, last Setup, now func() time.Time) *Reports {
	return &Reports{dir: dir, last: last, now: now}
}

// Setup returns that of the open report, and its ID. If there is none, that of new reports.
func (rs *Reports) Setup() (s Setup, open string) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if rs.open == nil {
		return rs.last, ""
	}
	return rs.open.setup, rs.open.id
}

// Last returns the setup of new reports.
func (rs *Reports) Last() Setup {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return rs.last
}

// Configure changes the setup of new reports and of the open one, which has to be still the one that Setup returned. A report never changes
// its IdP, so for another one it closes and Configure returns its ID. If the change cannot be saved in the report, nothing changes.
func (rs *Reports) Configure(s Setup, open string) (closed string, err error) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if rs.openID() != open {
		return "", ErrChanged
	}
	var r *Run
	switch old := rs.open; {
	case old == nil:
	case old.idp != s.SP.IdP():
		closed = old.id
	default:
		// Another Run instead of a change in this one, so that whoever holds it never sees a mixture.
		old.close()
		r = rs.saved(old.id, old.created, s)
		if err := r.replaceAll(old.content); err != nil {
			old.reopen()
			return "", err
		}
	}
	rs.last = s
	rs.change(r)
	return closed, nil
}

func (rs *Reports) openID() string {
	if rs.open == nil {
		return ""
	}
	return rs.open.id
}

// With calls f with the open report if it has the exchange, and again if the configuration changes meanwhile.
func (rs *Reports) With(exchange string, f func(*Run) error) error {
	for {
		r, err := rs.Of(exchange)
		if err != nil {
			return err
		}
		if err := f(r); !errors.Is(err, ErrClosed) {
			return err
		}
	}
}

// Declare answers a manual check of the open report, which has to be still that one if it is named, and again if the configuration
// changes meanwhile.
func (rs *Reports) Declare(report, entry string, a *suite.CheckAnswer) error {
	for {
		r, open := rs.Current()
		if report != "" && r.id != report {
			return fmt.Errorf("this answer is for the report %s: %w", report, ErrClosed)
		}
		if !open {
			return fmt.Errorf("no report is open: %w", ErrState)
		}
		if err := r.Declare(entry, a); !errors.Is(err, ErrClosed) {
			return err
		}
	}
}

// Current returns the open report. If there is none, it returns an empty one that is never saved, only to read it.
func (rs *Reports) Current() (r *Run, open bool) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if rs.open == nil {
		return rs.last.run(rs.now), false
	}
	return rs.open, true
}

// New makes an empty report and opens it.
func (rs *Reports) New() (*Run, error) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	r, err := rs.fresh()
	if err != nil {
		return nil, err
	}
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
		var err error
		if r, err = rs.fresh(); err != nil {
			return nil, nil, err
		}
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
	f, setup, err := rs.read(id, rs.last)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("report: %w", ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("the report %s cannot continue: %w: %w", id, err, ErrState)
	}
	r := rs.saved(id, f.Created, setup)
	r.content = content{f.Attempts, f.Checks}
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
	last := rs.Last()
	for _, id := range ids {
		f, _, err := rs.read(id, last)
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
	f, setup, err := rs.read(id, rs.Last())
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
	s.Done, s.Scenarios = progress(setup.Settings, suite.NewReport(setup.Settings, f.IdP, f.Attempts, rs.now()))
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

// read returns the file, its setup and why it cannot continue, if so. A file that cannot be read is nil.
func (rs *Reports) read(id string, last Setup) (*savedFile, Setup, error) {
	f, err := readFile(rs.path(id))
	switch {
	case err != nil:
		return nil, Setup{}, err
	case f.SP != last.SP.EntityID():
		return f, Setup{}, fmt.Errorf("the entity ID of the SP was %s and is now %s", f.SP, last.SP.EntityID())
	case f.ACS != last.SP.ACS():
		return f, Setup{}, fmt.Errorf("the SP received the responses in %s and now in %s", f.ACS, last.SP.ACS())
	}
	s, err := f.setup(last)
	return f, s, err
}

func (rs *Reports) fresh() (*Run, error) {
	if rs.last.SP.IdP() == "" {
		return nil, ErrNoIdP
	}
	now, b := rs.now().Round(0), make([]byte, 4)
	_, _ = rand.Read(b) // never fails
	return rs.saved(now.UTC().Format("20060102-150405-")+hex.EncodeToString(b), now, rs.last), nil
}

// saved returns an empty run whose changes all go to its file.
func (rs *Reports) saved(id string, created time.Time, s Setup) *Run {
	r := s.run(rs.now)
	r.id, r.created = id, created
	r.save = func(c content) error {
		return writeFile(rs.path(id), &savedFile{
			Version: version, Created: created, Updated: r.now(), IdP: r.idp, SP: s.SP.EntityID(), ACS: s.SP.ACS(),
			Declarations: s.Settings.Declarations, Tolerance: s.Settings.Tolerance.String(),
			SignRequests: s.SP.SignRequests(), Source: s.Source, Metadata: string(s.SP.IdPMetadata()), Attempts: c.attempts, Checks: c.checks,
		})
	}
	return r
}

// change opens a report, or none if it is nil, and closes the previous one, which no longer changes even if somebody still holds it.
func (rs *Reports) change(r *Run) {
	if rs.open != nil {
		rs.open.close()
	}
	if r != nil {
		r.changed = rs.changes.notify // not before, because its changes are not visible until it is open
	}
	rs.open = r
	rs.changes.notify()
}

func progress(c suite.Settings, rep *suite.Report) (done, total int) {
	for _, s := range rep.Scenarios {
		sc, missing := suite.Find(s.ID).For(c.Declarations)
		if len(missing) > 0 || len(sc.Steps) == 0 {
			continue
		}
		total++
		if complete(c, sc, s.Exchanges) {
			done++
		}
	}
	return done, total
}

func complete(c suite.Settings, sc *suite.Scenario, xs []*suite.Exchange) bool {
	for i, x := range xs {
		if !x.Settled() || len(sc.Unanswered(c, xs, i)) > 0 {
			return false
		}
		if x.Answers.Abandoned() {
			return true // there is no next exchange
		}
	}
	return len(xs) > 0
}
