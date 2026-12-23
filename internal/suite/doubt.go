package suite

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// session is what the user completed so far.
type session struct {
	done     []Factor
	verified bool // the authenticator also asked for a PIN, fingerprint or face
	distinct bool // a second factor and an authenticator that did not ask are of different types
}

func (s session) has(f Factor) bool { return slices.Contains(s.done, f) }

func (s session) and(x *exchange) session {
	s.done, s.verified = slices.Concat(s.done, x.Answers.Completed), s.verified || x.verified
	return s
}

// without leaves out what x asked for again.
func (s session) without(x *exchange) session {
	s.done = slices.DeleteFunc(slices.Clone(s.done), x.asked)
	s.verified = s.verified && !x.asked(PHRFactor)
	return s
}

func (s session) strength() strength {
	key, second, password := s.has(PHRFactor), s.has(SecondFactor), s.has(Password)
	switch {
	case key && (password || s.verified || second && s.distinct):
		return phishingResistant
	case second && password:
		return generalMFA
	case len(s.done) > 0:
		return single
	}
	return noFactor
}

// touchOnly says that all there is is an authenticator that asked for nothing.
func (s session) touchOnly() bool { return s.has(PHRFactor) && s.strength() == single }

// asksVerification says that the strength depends on Q-3: the authenticator was completed, and no password counts with it.
func asksVerification(xs []*Exchange, i int) bool {
	x := xs[i]
	if x.Answers == nil || !slices.Contains(x.Answers.Completed, PHRFactor) || slices.Contains(x.Answers.Completed, Password) {
		return false
	}
	return slices.Contains(x.Answers.Asked, Password) || !PasswordBefore(xs, i)
}

// PasswordBefore says that a password of an earlier exchange counts in exchange i, unless it is asked for again. An error to a forced
// authentication is judged by its own factors.
func PasswordBefore(xs []*Exchange, i int) bool {
	if x := xs[i]; x.ForceAuthn && x.Answered() && x.Response.Status != StatusSuccess {
		return false
	}
	return slices.ContainsFunc(xs[:i], func(x *Exchange) bool {
		return x.Answers != nil && slices.Contains(x.Answers.Completed, Password)
	})
}

// PauseMatters says that the exchange lasted enough to ask Q-4, whatever was completed.
func (s *Scenario) PauseMatters(c Settings, x *Exchange, i int) bool {
	return s.Steps[i].Pause && x.Answered() && x.Received.Sub(x.Sent) >= c.Wait()
}

// Questions that not every exchange needs.
const (
	Q3 = "Q-3"
	Q4 = "Q-4"
)

// Unanswered lists those that exchange i needs and has no answer to.
func (s *Scenario) Unanswered(c Settings, xs []*Exchange, i int) (qs []string) {
	x := xs[i]
	if newExchange(x).unready() != "" {
		return nil
	}
	if x.Answers.Verification == "" && asksVerification(xs, i) {
		qs = append(qs, Q3)
	}
	if x.Answers.Pause == "" && s.PauseMatters(c, x, i) && (session{done: x.Answers.Completed}).strength() == generalMFA {
		qs = append(qs, Q4)
	}
	return qs
}

// doubt is something that the answers leave open.
type doubt struct {
	exchange int // whose authenticator it is about, or -1 for the types of the factors
	why      string
}

const howVerified = "the authenticator asked for a PIN, fingerprint or face"

func doubts(xs []*Exchange) (out []doubt) {
	var done []Factor
	for i, x := range xs {
		if x.Answers == nil {
			continue
		}
		done = append(done, x.Answers.Completed...)
		if !asksVerification(xs, i) {
			continue
		}
		switch x.Answers.Verification {
		case Verified, NotVerified:
		case VerificationUnknown:
			out = append(out, doubt{i, fmt.Sprintf("exchange %d: nobody knows whether %s: find out and correct the answer, or repeat the scenario and complete the password too", i+1, howVerified)})
		default:
			out = append(out, doubt{i, fmt.Sprintf("exchange %d: Q-3 not answered: whether %s", i+1, howVerified)})
		}
	}
	if slices.Contains(done, PHRFactor) && slices.Contains(done, SecondFactor) {
		out = append(out, doubt{-1, "the second factor and an authenticator that asked for no PIN, fingerprint or face may be of the same type: repeat the scenario and complete the password too"})
	}
	return out
}

// Judge judges what is the same however the doubts are settled. What depends on one is not judged.
func (s *Scenario) Judge(c Settings, exchanges []*Exchange) Result {
	exchanges = exchanges[:min(len(exchanges), len(s.Steps))]
	open := doubts(exchanges)
	cases := make([]*judge, 1<<len(open)) // each bit settles a doubt; the first case has the least strength
	for n := range cases {
		verified, distinct := make([]bool, len(exchanges)), false
		for i, x := range exchanges {
			verified[i] = x.Answers != nil && x.Answers.Verification == Verified
		}
		for k, d := range open {
			if yes := n&(1<<k) != 0; d.exchange < 0 {
				distinct = yes
			} else {
				verified[d.exchange] = yes
			}
		}
		cases[n] = s.judgeCase(c, exchanges, verified, distinct)
	}
	res := agreed(cases)
	told := false
	for k, d := range open {
		matters := false
		for n := range cases {
			matters = matters || !cases[n].equal(cases[n^(1<<k)])
		}
		if matters && (d.exchange >= 0 || !told) {
			told = true
			res.Pending = append(res.Pending, d.why)
		}
	}
	return res
}

func (j *judge) equal(k *judge) bool {
	return slices.Equal(j.res.Verdicts, k.res.Verdicts) && slices.Equal(j.res.Pending, k.res.Pending)
}

// WrongAnyway starts the reason of an answer that is wrong whether or not the strength was performed.
const WrongAnyway = "wrong whether or not the strength was performed: the answer is "

func isWrongAnswer(v Verdict) bool { return strings.HasPrefix(v.Rule, "X-") && failed([]Verdict{v}) }

// agreed keeps what every case has.
func agreed(cases []*judge) (res Result) {
	least, others := cases[0], cases[1:]
	everywhere := func(n int, f func(Verdict) bool) bool {
		return !slices.ContainsFunc(others, func(j *judge) bool {
			for k, v := range j.res.Verdicts {
				if j.of[k] == n && f(v) {
					return false
				}
			}
			return true
		})
	}
	for k, v := range least.res.Verdicts {
		n := least.of[k]
		if !everywhere(n, func(w Verdict) bool { return w.Entry == v.Entry && w.Outcome == v.Outcome }) {
			if !isWrongAnswer(v) || !everywhere(n, isWrongAnswer) {
				continue
			}
			v.Reason = WrongAnyway + strings.TrimPrefix(v.Reason, notPerformed)
		}
		res.Verdicts = append(res.Verdicts, v)
	}
	common := func(of func(*judge) []string) (out []string) {
		for _, s := range of(least) {
			if !slices.ContainsFunc(others, func(j *judge) bool { return !slices.Contains(of(j), s) }) {
				out = append(out, s)
			}
		}
		return out
	}
	res.Notes = common(func(j *judge) []string { return j.res.Notes })
	res.Pending = common(func(j *judge) []string { return j.res.Pending })
	res.against = common(func(j *judge) []string { return j.res.against })
	return res
}

// sessionBefore says that an assertion has a time from before the request, by the clock of the IdP.
func (x *exchange) sessionBefore() bool {
	if x.Response == nil {
		return false
	}
	return slices.ContainsFunc(x.Response.Statements, func(s Statement) bool {
		return s.Instant != nil && s.Instant.Before(x.Sent.Add(x.clockGap()-rounding).Truncate(time.Second))
	})
}

// UsedAs says in words how the authenticator was used, or nothing if it is not answered.
func (v Verification) UsedAs() string {
	switch v {
	case Verified:
		return "with a PIN, fingerprint or face"
	case NotVerified:
		return "without a PIN, fingerprint or face"
	case VerificationUnknown:
	}
	return ""
}

// used is UsedAs for the evidence of the exchanges up to i, if there is no password to count with the authenticator.
func used(xs []*Exchange, i int) string {
	var done []Factor
	best := NotVerified
	for _, x := range xs[:i+1] {
		if x.Answers == nil {
			continue
		}
		done = append(done, x.Answers.Completed...)
		if !slices.Contains(x.Answers.Completed, PHRFactor) {
			continue
		}
		switch v := x.Answers.Verification; {
		case v == Verified:
			best = Verified
		case v != NotVerified && best != Verified:
			best = VerificationUnknown
		}
	}
	switch {
	case !slices.Contains(done, PHRFactor) || slices.Contains(done, Password):
		return ""
	case best == VerificationUnknown:
		return ", and it is not known whether " + howVerified
	}
	return ", " + best.UsedAs()
}
