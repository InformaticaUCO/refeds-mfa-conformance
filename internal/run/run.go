// Package run keeps the state of the reports: the attempts at each scenario and their exchanges.
package run

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/sp"
	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/suite"
)

// Run is the state of one report. It is safe for concurrent use.
type Run struct {
	id       string
	created  time.Time
	setup    Setup
	settings suite.Settings
	sp       *sp.SP
	read     func(encoded, requestID string, now time.Time) *suite.Observation
	idp      string
	now      func() time.Time
	save     func(content) error // nil: only in memory
	changed  func()              // after each change, with the lock held; nil if nobody has to know

	mu     sync.Mutex
	closed bool
	content
}

// content is what changes in a report. Nothing in it is changed, only replaced.
type content struct {
	attempts []*suite.Attempt
	checks   map[string]suite.CheckAnswer // the manual checks that the operator answered
}

// Errors that a caller may tell apart.
var (
	ErrNotFound = errors.New("not found")
	ErrState    = errors.New("not possible now")
	ErrInput    = errors.New("invalid answer")
	ErrClosed   = errors.New("the report is not open")
	ErrNoIdP    = fmt.Errorf("no IdP is configured yet, see /configuration: %w", ErrState)
)

// WaitError says that the scenario needs time between two exchanges.
type WaitError struct {
	Until time.Time
	Left  time.Duration
}

func (e *WaitError) Error() string {
	return "wait until " + e.Until.UTC().Format(time.RFC3339) + " to start this exchange"
}

// New starts an empty run, kept only in memory. now is the clock of the SP.
func New(settings suite.Settings, s *sp.SP, idp string, now func() time.Time) *Run {
	settings.ErrorURL = s.ErrorURL()
	wall := func() time.Time { return now().Round(0) } // a saved time has no monotonic clock
	return &Run{settings: settings, sp: s, read: s.Read, idp: idp, now: wall}
}

// ID of the report, empty if it is only in memory.
func (r *Run) ID() string { return r.id }

// Settings of the run.
func (r *Run) Settings() suite.Settings { return r.settings }

// commit is the only way to change the content: if it cannot be saved, nothing changes.
func (r *Run) commit(c content) error {
	if r.closed {
		return ErrClosed
	}
	if r.save != nil {
		if err := r.save(c); err != nil {
			return fmt.Errorf("the change could not be saved: %w", err)
		}
	}
	r.content = c
	if r.changed != nil {
		r.changed()
	}
	return nil
}

// replace commits a new version of an exchange.
func (r *Run) replace(a *suite.Attempt, i int, x suite.Exchange) error {
	b := clone(a)
	b.Exchanges[i] = &x
	as := slices.Clone(r.attempts)
	as[slices.Index(as, a)] = b
	return r.commit(content{as, r.checks})
}

// close ends the changes, once those under way have ended. It can still be read.
func (r *Run) close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
}

// reopen undoes close.
func (r *Run) reopen() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = false
}

// Start begins a new attempt at a scenario; it replaces the previous one in the report.
func (r *Run) Start(scenario string) (*suite.Attempt, error) {
	sc := suite.Find(scenario)
	if sc == nil {
		return nil, fmt.Errorf("scenario %q: %w", scenario, ErrNotFound)
	}
	sc, missing := sc.For(r.settings.Declarations)
	if len(missing) > 0 {
		return nil, fmt.Errorf("%s needs the declarations %v: %w", sc.ID, missing, ErrState)
	}
	if len(sc.Steps) == 0 {
		return nil, fmt.Errorf("%s has no exchange to start: %w", sc.ID, ErrState)
	}
	a := &suite.Attempt{Scenario: sc.ID}
	for _, s := range sc.Steps {
		b := make([]byte, 16)
		_, _ = rand.Read(b) // never fails
		a.Exchanges = append(a.Exchanges, &suite.Exchange{ID: hex.EncodeToString(b), Request: s.Request, ForceAuthn: s.ForceAuthn})
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.commit(content{append(slices.Clip(r.attempts), a), r.checks}); err != nil {
		return nil, err
	}
	return clone(a), nil
}

func find(attempts []*suite.Attempt, id string) (*suite.Attempt, int) {
	for _, a := range attempts {
		if i := slices.IndexFunc(a.Exchanges, func(x *suite.Exchange) bool { return x.ID == id }); i >= 0 {
			return a, i
		}
	}
	return nil, 0
}

// Place returns the scenario of an exchange, empty if there is none, its number there and whether a later attempt replaced it.
func (r *Run) Place(id string) (scenario string, number int, replaced bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	a, i := find(r.attempts, id)
	if a == nil {
		return "", 0, false
	}
	later := r.attempts[slices.Index(r.attempts, a)+1:]
	return a.Scenario, i + 1, slices.ContainsFunc(later, func(b *suite.Attempt) bool { return b.Scenario == a.Scenario })
}

// find returns an exchange that can be changed, and the scenario it belongs to.
func (r *Run) find(id string) (*suite.Attempt, int, *suite.Scenario, error) {
	if r.closed {
		return nil, 0, nil, ErrClosed
	}
	return r.look(id)
}

// look also finds it in a report that is no longer open, which can still be read.
func (r *Run) look(id string) (*suite.Attempt, int, *suite.Scenario, error) {
	a, i := find(r.attempts, id)
	if a == nil {
		return nil, 0, nil, fmt.Errorf("exchange: %w", ErrNotFound)
	}
	if sc := suite.Find(a.Scenario); sc != nil {
		if sc, missing := sc.For(r.settings.Declarations); len(missing) == 0 && sc.Fits(r.settings, a) {
			return a, i, sc, nil
		}
	}
	return nil, 0, nil, fmt.Errorf("this attempt at %s does not fit the current declarations or clock tolerance; repeat the scenario: %w", a.Scenario, ErrState)
}

// NotBefore is the earliest time to begin an exchange. It fails if the exchange cannot begin at all.
func (r *Run) notBefore(a *suite.Attempt, i int, sc *suite.Scenario) (time.Time, error) {
	x := a.Exchanges[i]
	if x.Finished() {
		return time.Time{}, fmt.Errorf("this exchange is finished, so its address no longer works. The page of %s shows what to do next: %w", a.Scenario, ErrState)
	}
	if i == 0 {
		return time.Time{}, nil
	}
	prev := a.Exchanges[i-1]
	if !prev.Answered() {
		return time.Time{}, fmt.Errorf("the previous exchange has no response: %w", ErrState)
	}
	return prev.Received.Add(sc.Steps[i].MinWait(r.settings)), nil
}

// Begin builds the request of an exchange and starts its clock. Once: another request would spoil the login under way.
func (r *Run) Begin(id string) (*sp.Request, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	a, i, sc, err := r.find(id)
	if err != nil {
		return nil, err
	}
	from, err := r.notBefore(a, i, sc)
	if err != nil {
		return nil, err
	}
	x := *a.Exchanges[i]
	if !x.Sent.IsZero() {
		return nil, fmt.Errorf("this exchange has already started; if the login was lost, restart it in the page of %s or, if the user had completed anything, start the scenario again: %w", a.Scenario, ErrState)
	}
	now := r.now()
	if now.Before(from) {
		return nil, &WaitError{Until: from, Left: from.Sub(now)}
	}
	req, err := r.sp.NewRequest(x.Request, x.ForceAuthn, x.ID, now)
	if err != nil {
		return nil, err
	}
	x.RequestID, x.RequestXML, x.Sent = req.ID, req.XML, now
	if err := r.replace(a, i, x); err != nil {
		return nil, err
	}
	return req, nil
}

// Restart forgets the request of an exchange that has no response, so that it can begin again. The mark that it leaves tells the
// judge that the user may have completed something that nobody declared.
func (r *Run) Restart(id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	a, i, _, err := r.find(id)
	if err != nil {
		return err
	}
	x := a.Exchanges[i]
	if x.Sent.IsZero() || x.Finished() {
		return fmt.Errorf("only an exchange that is waiting can be restarted: %w", ErrState)
	}
	return r.replace(a, i, suite.Exchange{ID: x.ID, Request: x.Request, ForceAuthn: x.ForceAuthn, Restarted: true})
}

// waiting finds the exchange that expects a response.
func (r *Run) waiting(relayState string) (*suite.Attempt, int, error) {
	a, i, _, err := r.find(relayState)
	if err != nil {
		return nil, 0, err
	}
	x := a.Exchanges[i]
	if x.Sent.IsZero() || x.Finished() {
		return nil, 0, fmt.Errorf("no response is expected for this exchange: %w", ErrState)
	}
	return a, i, nil
}

// Receive records the response posted with a RelayState, which is the ID of the exchange. It returns the scenario and,
// if the response was refused, why: the exchange then goes on waiting, because anyone can post a message.
func (r *Run) Receive(relayState, samlResponse string) (scenario, refusal string, err error) {
	r.mu.Lock()
	a, i, err := r.waiting(relayState)
	if err != nil {
		r.mu.Unlock()
		return "", "", err
	}
	requestID, received := a.Exchanges[i].RequestID, r.now()
	r.mu.Unlock()

	o := r.read(samlResponse, requestID, received) // may take long, so without the lock

	r.mu.Lock()
	defer r.mu.Unlock()
	if a, i, err = r.waiting(relayState); err != nil {
		return "", "", err
	}
	x := *a.Exchanges[i]
	if x.RequestID != requestID {
		return "", "", fmt.Errorf("the exchange was restarted: %w", ErrState)
	}
	x.Received, x.Response = received, o
	if x.Answered() && x.Answers != nil { // whatever they say, they are from before it
		early, yes := *x.Answers, true
		early.StillTrying, early.WayOut = &yes, nil
		x.Answers = &early
	}
	if err := r.replace(a, i, x); err != nil {
		return "", "", err
	}
	return a.Scenario, o.Refusal, nil
}

// Answer records the answers to the questions. It can be repeated. With a valid response, only answers without Q-2 are final.
func (r *Run) Answer(id string, in suite.Answers) error {
	for _, f := range slices.Concat(in.Asked, in.Completed) {
		if !slices.Contains(suite.Factors, f) {
			return fmt.Errorf("%w: unknown factor %q", ErrInput, f)
		}
	}
	for _, f := range in.Completed {
		if !slices.Contains(in.Asked, f) {
			return fmt.Errorf("%w: %q was completed but not asked for", ErrInput, f)
		}
	}
	if in.Choice && len(in.Asked) < 2 {
		return fmt.Errorf("%w: a choice needs at least two factors asked for", ErrInput)
	}
	if v := in.Verification; v != "" && v != suite.Verified && v != suite.NotVerified && v != suite.VerificationUnknown {
		return fmt.Errorf("%w: unknown user_verification %q", ErrInput, v)
	}
	if p := in.Pause; p != "" && p != suite.PauseBetween && p != suite.PauseElsewhere {
		return fmt.Errorf("%w: unknown pause %q", ErrInput, p)
	}
	if in.Asked == nil {
		return fmt.Errorf("%w: Q-1 is not answered", ErrInput)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	a, i, _, err := r.find(id)
	if err != nil {
		return err
	}
	x := *a.Exchanges[i]
	if x.Sent.IsZero() {
		return fmt.Errorf("the exchange has not started: %w", ErrState)
	}
	if x.Answered() {
		if in.StillTrying != nil || in.WayOut != nil { // written without knowing of the response
			yes := true
			in.StillTrying, in.WayOut = &yes, nil
		}
	} else if in.StillTrying == nil || !*in.StillTrying && in.WayOut == nil {
		return fmt.Errorf("%w: there is no response, so Q-2 needs an answer", ErrInput)
	}
	x.Answers = &in
	return r.replace(a, i, x)
}

// Exchange returns a copy of the exchange, and from when it can begin.
func (r *Run) Exchange(id string) (x *suite.Exchange, notBefore time.Time, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	a, i, sc, err := r.look(id)
	if err != nil {
		return nil, time.Time{}, err
	}
	from, _ := r.notBefore(a, i, sc)
	return clone(a).Exchanges[i], from, nil
}

// Reset forgets every attempt. The manual checks do not depend on them.
func (r *Run) Reset() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.commit(content{checks: r.checks})
}

func (r *Run) replaceAll(c content) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.commit(c)
}

// Declare records what the operator answers to a manual check, or forgets it if there is no answer.
func (r *Run) Declare(entry string, a *suite.CheckAnswer) error {
	if suite.Question(entry) == "" {
		return fmt.Errorf("manual check %q: %w", entry, ErrNotFound)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	checks := maps.Clone(r.checks)
	if a == nil {
		if _, ok := checks[entry]; !ok {
			return nil
		}
		delete(checks, entry)
		return r.commit(content{r.attempts, checks})
	}
	in := suite.CheckAnswer{Reply: a.Reply, Note: strings.TrimSpace(strings.ReplaceAll(a.Note, "\r\n", "\n")), At: r.now().UTC()}
	if err := in.Check(); err != nil {
		return fmt.Errorf("%w: %w", ErrInput, err)
	}
	if !slices.ContainsFunc(r.judge(r.content).Entries, func(e suite.EntryReport) bool { return e.ID == entry && e.Question != "" }) {
		return fmt.Errorf("%s does not apply with the current declarations: %w", entry, ErrState)
	}
	if checks == nil {
		checks = map[string]suite.CheckAnswer{}
	}
	checks[entry] = in
	return r.commit(content{r.attempts, checks})
}

// Report judges what there is so far.
func (r *Run) Report() *suite.Report {
	r.mu.Lock()
	c := r.content
	r.mu.Unlock()
	return r.judge(c)
}

func (r *Run) judge(c content) *suite.Report {
	rep := suite.NewReport(r.settings, r.idp, c.attempts, r.now())
	rep.Declare(c.checks)
	return rep
}

// clone copies the exchanges. Their responses and answers are never changed, only replaced.
func clone(a *suite.Attempt) *suite.Attempt {
	c := &suite.Attempt{Scenario: a.Scenario}
	for _, x := range a.Exchanges {
		y := *x
		c.Exchanges = append(c.Exchanges, &y)
	}
	return c
}
