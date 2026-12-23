package server

import (
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/suite"
)

// brokenIdP is the scenario for which the operator has to break the IdP.
const brokenIdP = "S-20"

// phase of an exchange for the tester.
type phase string

const (
	later     phase = "later"
	pause     phase = "pause" // the scenario has to wait
	open      phase = "open"  // its address, in the browser of the user
	waiting   phase = "waiting"
	questions phase = "questions"
	settled   phase = "settled"
)

type step struct {
	suite.Step
	X         *suite.Exchange // nil until the scenario starts
	N         int
	Scenario  string
	Phase     phase
	Wait      time.Duration // since the previous response
	Left      time.Duration // of that wait, in whole seconds
	NotBefore time.Time
	Pause     time.Duration // between the two factors
	StartURL  string
	Left3     bool // Q-3 is not answered
	Left4     bool

	PasswordBefore bool          // in the session, so that Q-3 is needed only if it is asked for again
	Waited         time.Duration // the pause that Q-4 is about, or none
}

// QuestionLeft says that the rest is answered.
func (s step) QuestionLeft() bool { return s.Left3 || s.Left4 }

// Current says that this is what is due now.
func (s step) Current() bool { return s.Phase != later && s.Phase != settled }

// MayStrand says that a user who cannot go on is an expected result.
func (s step) MayStrand() bool { return s.Scenario == brokenIdP }

// stepsOf returns the steps of a scenario. One at most is current, and an abandoned exchange has none after it.
func stepsOf(c suite.Settings, sc *suite.Scenario, xs []*suite.Exchange, now time.Time) (out []step) {
	reached := len(xs) > 0
	for i, st := range sc.Steps {
		s := step{Step: st, N: i + 1, Scenario: sc.ID, Phase: later, Wait: st.MinWait(c)}
		if st.Pause {
			s.Pause = c.Wait()
		}
		if len(xs) > 0 {
			s.X = xs[i]
		}
		if reached {
			var from time.Time
			if i > 0 {
				from = xs[i-1].Received.Add(s.Wait)
			}
			s.Phase = phaseOf(xs[i], now.Before(from))
			s.PasswordBefore = suite.PasswordBefore(xs, i)
			if sc.PauseMatters(c, xs[i], i) {
				s.Waited = c.Wait()
			}
			if s.Phase == settled {
				qs := sc.Unanswered(c, xs, i)
				s.Left3, s.Left4 = slices.Contains(qs, suite.Q3), slices.Contains(qs, suite.Q4)
				if s.QuestionLeft() {
					s.Phase = questions
				}
			}
			if s.Phase == pause {
				s.NotBefore, s.Left = from, time.Duration(math.Ceil(from.Sub(now).Seconds()))*time.Second
			}
			reached = s.Phase == settled
		}
		out = append(out, s)
		if s.Phase == settled && xs[i].Answers.Abandoned() {
			break
		}
	}
	return out
}

func phaseOf(x *suite.Exchange, early bool) phase {
	switch {
	case x.Settled():
		return settled
	case x.Finished():
		return questions
	case !x.Sent.IsZero():
		return waiting
	case early:
		return pause
	}
	return open
}

// standing of a scenario in the run.
type standing string

const (
	automatic   standing = "automatic"
	unavailable standing = "unavailable"
	repeat      standing = "repeat"
	toDo        standing = "to-do"
	underWay    standing = "under-way"
	done        standing = "done"
)

type scenarioState struct {
	scenarioResult
	Standing standing
	Due      string // what the tester has to do now
}

// board is the state of all the scenarios.
type board struct {
	Scenarios   []scenarioState
	Done, Total int // of those that need the tester
}

func newBoard(c suite.Settings, r *suite.Report) *board {
	b := &board{}
	for _, sr := range r.Scenarios {
		s := scenarioState{scenarioResult: newScenarioResult(sr)}
		sc, _ := suite.Find(sr.ID).For(c.Declarations)
		switch {
		case len(sr.Missing) > 0:
			s.Standing = unavailable
		case len(sc.Steps) == 0:
			s.Standing = automatic
		case sr.Stale:
			s.Standing = repeat
		case len(sr.Exchanges) == 0:
			s.Standing = toDo
		default:
			s.Standing = done
			for _, st := range stepsOf(c, sc, sr.Exchanges, r.Generated) {
				if st.Current() {
					s.Standing, s.Due = underWay, st.due()
				}
			}
		}
		if s.Standing != unavailable && s.Standing != automatic {
			b.Total++
		}
		if s.Standing == done {
			b.Done++
		}
		b.Scenarios = append(b.Scenarios, s)
	}
	return b
}

func (s step) due() string {
	return fmt.Sprintf(map[phase]string{
		pause:     "wait to start exchange %d",
		open:      "open the address of exchange %d",
		waiting:   "waiting for the response of exchange %d",
		questions: "answer the questions of exchange %d",
	}[s.Phase], s.N)
}

// NextAfter recommends a scenario other than id: first one under way, and then the next to do. It is nil if there is none.
func (b *board) NextAfter(id string) *scenarioState {
	at := slices.IndexFunc(b.Scenarios, func(s scenarioState) bool { return s.ID == id })
	var next, last *scenarioState
	for i := range b.Scenarios {
		s := &b.Scenarios[(at+1+i)%len(b.Scenarios)]
		switch {
		case s.ID == id:
		case s.Standing == underWay:
			return s
		case s.Standing != toDo && s.Standing != repeat:
		case s.ID == brokenIdP:
			last = s
		case next == nil:
			next = s
		}
	}
	if next == nil {
		return last
	}
	return next
}

func (s step) answers() suite.Answers {
	if s.X == nil || s.X.Answers == nil {
		return suite.Answers{}
	}
	return *s.X.Answers
}

// Asked, Completed, Choice and Q2 fill the form with the answers so far.
func (s step) Asked(f suite.Factor) bool { return slices.Contains(s.answers().Asked, f) }

// Completed is the other half of Q-1.
func (s step) Completed(f suite.Factor) bool { return slices.Contains(s.answers().Completed, f) }

// Choice says that the factors asked for were alternatives.
func (s step) Choice() bool { return s.answers().Choice }

// Verification is the answer to Q-3.
func (s step) Verification() suite.Verification { return s.answers().Verification }

// Used tells the answer to Q-3 if it matters.
func (s step) Used() string {
	if a := s.answers(); slices.Contains(a.Completed, suite.PHRFactor) && !slices.Contains(a.Completed, suite.Password) {
		return a.Verification.UsedAs()
	}
	return ""
}

// PauseAt is the answer to Q-4.
func (s step) PauseAt() suite.Pause { return s.answers().Pause }

// Q2 is the value of the field with that name.
func (s step) Q2() string {
	switch a := s.answers(); {
	case a.StillTrying == nil:
		return ""
	case *a.StillTrying:
		return "trying"
	case a.WayOut != nil && *a.WayOut:
		return "way"
	}
	return "stranded"
}
