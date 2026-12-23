// Package run keeps the state of a run: the attempts at each scenario and their exchanges. It is in memory only.
package run

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/sp"
	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/suite"
)

// Run is safe for concurrent use.
type Run struct {
	settings suite.Settings
	sp       *sp.SP
	read     func(encoded, requestID string, now time.Time) *suite.Observation
	idp      string
	now      func() time.Time

	mu       sync.Mutex
	attempts []*suite.Attempt
}

// Errors that a caller may tell apart.
var (
	ErrNotFound = errors.New("not found")
	ErrState    = errors.New("not possible now")
	ErrInput    = errors.New("invalid answer")
)

// WaitError says that the scenario needs time between two exchanges.
type WaitError struct {
	Until time.Time
	Left  time.Duration
}

func (e *WaitError) Error() string {
	return "wait until " + e.Until.UTC().Format(time.RFC3339) + " to start this exchange"
}

// New starts an empty run. now is the clock of the SP.
func New(settings suite.Settings, s *sp.SP, idp string, now func() time.Time) *Run {
	settings.ErrorURL = s.ErrorURL()
	return &Run{settings: settings, sp: s, read: s.Read, idp: idp, now: now}
}

// Settings of the run.
func (r *Run) Settings() suite.Settings { return r.settings }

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
	r.attempts = append(r.attempts, a)
	return clone(a), nil
}

func (r *Run) find(id string) (*suite.Attempt, int) {
	for _, a := range r.attempts {
		if i := slices.IndexFunc(a.Exchanges, func(x *suite.Exchange) bool { return x.ID == id }); i >= 0 {
			return a, i
		}
	}
	return nil, 0
}

// NotBefore is the earliest time to begin an exchange. It fails if the exchange cannot begin at all.
func (r *Run) notBefore(a *suite.Attempt, i int) (time.Time, error) {
	x := a.Exchanges[i]
	if x.Finished() {
		return time.Time{}, fmt.Errorf("this exchange is finished; start the scenario again: %w", ErrState)
	}
	if i == 0 {
		return time.Time{}, nil
	}
	prev := a.Exchanges[i-1]
	if !prev.Answered() {
		return time.Time{}, fmt.Errorf("the previous exchange has no response: %w", ErrState)
	}
	sc, _ := suite.Find(a.Scenario).For(r.settings.Declarations)
	return prev.Received.Add(sc.Steps[i].MinWait(r.settings)), nil
}

// Begin builds the request of an exchange and starts its clock. Once: another request would spoil the login under way.
func (r *Run) Begin(id string) (*sp.Request, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	a, i := r.find(id)
	if a == nil {
		return nil, fmt.Errorf("exchange: %w", ErrNotFound)
	}
	from, err := r.notBefore(a, i)
	if err != nil {
		return nil, err
	}
	x := a.Exchanges[i]
	if !x.Sent.IsZero() {
		return nil, fmt.Errorf("this exchange has already started; if the login was lost, restart it in the page of %s: %w", a.Scenario, ErrState)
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
	return req, nil
}

// Restart forgets the request of an exchange that has no response, so that it can begin again.
func (r *Run) Restart(id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	a, i := r.find(id)
	if a == nil {
		return fmt.Errorf("exchange: %w", ErrNotFound)
	}
	x := a.Exchanges[i]
	if x.Sent.IsZero() || x.Finished() {
		return fmt.Errorf("only an exchange that is waiting can be restarted: %w", ErrState)
	}
	a.Exchanges[i] = &suite.Exchange{ID: x.ID, Request: x.Request, ForceAuthn: x.ForceAuthn}
	return nil
}

// waiting finds the exchange that expects a response.
func (r *Run) waiting(relayState string) (*suite.Attempt, *suite.Exchange, error) {
	a, i := r.find(relayState)
	if a == nil {
		return nil, nil, fmt.Errorf("no exchange for this RelayState: %w", ErrNotFound)
	}
	x := a.Exchanges[i]
	if x.Sent.IsZero() || x.Finished() {
		return nil, nil, fmt.Errorf("no response is expected for this exchange: %w", ErrState)
	}
	return a, x, nil
}

// Receive records the response posted with a RelayState, which is the ID of the exchange. It returns the scenario and,
// if the response was refused, why: the exchange then goes on waiting, because anyone can post a message.
func (r *Run) Receive(relayState, samlResponse string) (scenario, refusal string, err error) {
	r.mu.Lock()
	_, x, err := r.waiting(relayState)
	if err != nil {
		r.mu.Unlock()
		return "", "", err
	}
	requestID, received := x.RequestID, r.now()
	r.mu.Unlock()

	o := r.read(samlResponse, requestID, received) // may take long, so without the lock

	r.mu.Lock()
	defer r.mu.Unlock()
	a, x, err := r.waiting(relayState)
	if err != nil {
		return "", "", err
	}
	if x.RequestID != requestID {
		return "", "", fmt.Errorf("the exchange was restarted: %w", ErrState)
	}
	x.Received, x.Response = received, o
	return a.Scenario, o.Refusal, nil
}

// Answer records Q-1 and Q-2. It can be repeated.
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
	if in.Asked == nil {
		return fmt.Errorf("%w: Q-1 is not answered", ErrInput)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	a, i := r.find(id)
	if a == nil {
		return fmt.Errorf("exchange: %w", ErrNotFound)
	}
	x := a.Exchanges[i]
	if x.Sent.IsZero() {
		return fmt.Errorf("the exchange has not started: %w", ErrState)
	}
	if x.Response != nil {
		in.StillTrying, in.WayOut = nil, nil
	} else if in.StillTrying == nil || !*in.StillTrying && in.WayOut == nil {
		return fmt.Errorf("%w: there is no response, so Q-2 needs an answer", ErrInput)
	}
	x.Answers = &in
	return nil
}

// Exchange returns a copy of the exchange, and from when it can begin.
func (r *Run) Exchange(id string) (x *suite.Exchange, notBefore time.Time, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	a, i := r.find(id)
	if a == nil {
		return nil, time.Time{}, fmt.Errorf("exchange: %w", ErrNotFound)
	}
	from, _ := r.notBefore(a, i)
	return clone(a).Exchanges[i], from, nil
}

// Reset forgets every attempt.
func (r *Run) Reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.attempts = nil
}

// Report judges what there is so far.
func (r *Run) Report() *suite.Report {
	r.mu.Lock()
	var as []*suite.Attempt
	for _, a := range r.attempts {
		as = append(as, clone(a))
	}
	r.mu.Unlock()
	return suite.NewReport(r.settings, r.idp, as, r.now())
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
