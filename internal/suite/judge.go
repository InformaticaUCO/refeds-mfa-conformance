package suite

import (
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
)

type strength int

const (
	noFactor strength = iota
	single
	generalMFA
	phishingResistant
)

// rounding allows for times cut to the second when two of the same IdP are compared.
const rounding = time.Second

// Result is a scenario judged.
type Result struct {
	Verdicts []Verdict
	Notes    []string
	Pending  []string // why something was not judged
	against  []string // manual entries that it shows not to be so
}

// judgeCase applies the common checks and the answer rules to every exchange, and then the checks of the scenario. A
// failure counts wherever it is found, but only the entries the scenario covers can be met.
func (s *Scenario) judgeCase(c Settings, exchanges []*Exchange, verified []bool, distinct bool) *judge {
	j := &judge{sc: s, cfg: c}
	ready, known := true, true // known: the strength performed in the session follows from the answers
	done := session{distinct: distinct}
	for i, given := range exchanges {
		x := newExchange(given)
		x.verified = verified[i]
		earlier := done
		if x.Answers != nil {
			done = done.and(x)
		}
		x.session = done
		x.performed = done.strength()
		j.n = i
		if why := x.unready(); why != "" {
			ready, known = false, false
			j.pend(fmt.Sprintf("exchange %d: %s", i+1, why))
			continue
		}
		j.x, j.src = append(j.x, x), x
		j.notes(x, i+1)
		if why := x.notFollowed(s, i, earlier); why != "" {
			ready, known = false, false
			j.pend(fmt.Sprintf("exchange %d: %s", i+1, why))
		}
		x.known = known
		if known && x.partlyForced() {
			x.known = false
			j.pend(fmt.Sprintf("exchange %d: not all the factors were asked for again, so the error may be right (A-5)", i+1))
		}
		j.res.against = append(j.res.against, x.against(s, i)...)
		j.common(x)
		if x.known {
			j.answer(x, i)
		}
	}
	if len(exchanges) < len(s.Steps) {
		ready = false
		j.pend("not run")
	}
	if ready {
		s.judge(j)
	}
	return j
}

// notFollowed says why the answers do not tell the strength performed, if they do not.
func (x *exchange) notFollowed(s *Scenario, i int, earlier session) string {
	if x.Restarted && !x.askedAgain(earlier) {
		return "it was restarted, and the IdP did not ask again for every factor, so what was completed in the lost login may still count: " + s.again()
	}
	if i == 0 && x.askedNothing() && x.isSuccess() && x.Response.Assertions > 0 {
		return "the IdP answered without asking for anything, so there was a session already: the precondition did not hold"
	}
	if i == 0 && x.secondAlone() && x.isSuccess() && (x.Request == None && x.Response.Assertions > 0 || slices.ContainsFunc([]string{GeneralID, PHRID}, x.answers)) {
		return "only a second factor was completed, without a password: either there was a session already, or that authenticator does both factors. " +
			"To tell, " + s.again() + "; if the IdP still asks for no password, use a user with two separate factors"
	}
	if s.ID == "S-19" && x.session.touchOnly() && x.isSuccess() && x.has(PHRID) {
		return "it cannot be told if the remembered device stands for the other factor: start the scenario again, with a remembered device and no session, and complete the password too"
	}
	if i == 0 && x.session.touchOnly() && !x.asked(Password) && x.isSuccess() && x.sessionBefore() {
		return "AuthnInstant is from before the exchange, so there may have been a session with a password: " + s.again()
	}
	if _, sure := x.Answers.AskedBeyond(SecondFactor, PHRFactor); s.ID == "S-18" && i == 1 && !sure {
		return "the answers do not tell whether a second factor was asked for after the password. Correct them: " +
			"if it was, take away the choice; if all were alternatives to the password, leave only one of them as asked for"
	}
	// A factor of the session that the IdP asked for again and did not get no longer counts for sure.
	if x.reached() && earlier.without(x).and(x).strength() != x.performed {
		if slices.ContainsFunc(x.Answers.Asked, func(f Factor) bool { return earlier.has(f) && !slices.Contains(x.Answers.Completed, f) }) {
			return "the tester was asked again for a factor of the session and did not complete it"
		}
		return "the authenticator asked for a PIN, fingerprint or face earlier in the session, but it was used without it this time: " + s.again()
	}
	return ""
}

// secondAlone says that a second factor was completed and the password not even refused.
func (x *exchange) secondAlone() bool {
	return x.performed == single && slices.Contains(x.Answers.Completed, SecondFactor) && (x.Answers.Choice || !x.asked(Password))
}

// answers says that id was requested and asserted.
func (x *exchange) answers(id string) bool {
	return slices.Contains(x.Request.Contexts(), id) && x.has(id)
}

// askedAgain says that nothing completed in a lost login can change the result: the IdP asked anew for all that the session lacked.
func (x *exchange) askedAgain(earlier session) bool {
	has := func(f Factor) bool { return x.asked(f) || earlier.has(f) }
	switch {
	case x.askedNothing(), len(earlier.done) == 0 && !x.asked(Password):
		return false
	case !has(Password) && !earlier.and(x).verified, earlier.and(x).touchOnly() && !x.asked(SecondFactor): // either may be the other factor
		return false
	case x.Request == PHR:
		return has(PHRFactor)
	case x.Request == General, x.Request == GeneralPHR:
		return has(SecondFactor) || has(PHRFactor)
	}
	return true
}

// again says how to repeat the scenario.
func (s *Scenario) again() string {
	if strings.Contains(s.Preconditions, "fresh") {
		return "start the scenario again with a fresh browser"
	}
	return "start the scenario again, with a remembered device and no session"
}

// partlyForced says that a forced authentication ended in an error without all the factors of the strength requested.
func (x *exchange) partlyForced() bool {
	return x.ForceAuthn && x.isError() && x.reached() && !x.Request.reachedBy(session{distinct: x.session.distinct}.and(x).strength())
}

// exchange is an Exchange ready to judge.
type exchange struct {
	*Exchange
	verified  bool     // the authenticator asked for a PIN, fingerprint or face
	session   session  // with this exchange
	performed strength // in the session
	known     bool     // performed is certain
	refused   string   // why the message before giving up was refused
}

func newExchange(x *Exchange) *exchange {
	y, refused := x.Effective()
	return &exchange{Exchange: y, refused: refused}
}

func (x *exchange) unready() string {
	switch {
	case x.Sent.IsZero():
		return "not started"
	case x.Response != nil && x.Response.Refusal != "":
		return "response refused: " + x.Response.Refusal
	case x.Response == nil && !x.Answers.Abandoned():
		return "no response yet"
	case x.Answers == nil || x.Answers.Asked == nil:
		return "Q-1 not answered"
	case x.Response != nil && !x.Settled():
		return "the answers are from before the response: confirm or correct them now that it has arrived"
	case x.Response == nil && x.Answers.WayOut == nil:
		return "Q-2 not answered"
	case x.Response == nil && *x.Answers.WayOut:
		return "the tester stopped although the IdP offered a way forward or back"
	}
	return ""
}

// unsigned says that the verdicts on x rest on a message without a signature: its status, or that it has no assertion.
func (x *exchange) unsigned() bool {
	return x.Response != nil && !x.Response.Signed && (x.isError() || x.Response.Assertions == 0)
}

func (x *exchange) asked(f Factor) bool { return slices.Contains(x.Answers.Asked, f) }
func (x *exchange) askedNothing() bool  { return len(x.Answers.Asked) == 0 }
func (x *exchange) isError() bool       { return x.Response != nil && x.Response.Status != StatusSuccess }
func (x *exchange) isSuccess() bool     { return x.Response != nil && x.Response.Status == StatusSuccess }

func (x *exchange) refs() (refs []string) {
	if x.Response == nil {
		return nil
	}
	for _, s := range x.Response.Statements {
		refs = append(refs, s.ClassRefs...)
	}
	return refs
}

func (x *exchange) has(id string) bool  { return slices.Contains(x.refs(), id) }
func (x *exchange) hasIdentifier() bool { return x.has(GeneralID) || x.has(PHRID) }

// only says that id is asserted and nothing else is.
func (x *exchange) only(id string) bool {
	return x.has(id) && !slices.ContainsFunc(x.refs(), func(r string) bool { return r != id })
}

// marked returns the statements with one of the identifiers.
func (x *exchange) marked(ids ...string) (out []Statement) {
	if x.Response == nil {
		return nil
	}
	for _, s := range x.Response.Statements {
		if slices.ContainsFunc(s.ClassRefs, func(r string) bool { return slices.Contains(ids, r) }) {
			out = append(out, s)
		}
	}
	return out
}

// latest is the last valid AuthnInstant of the statements with id.
func (x *exchange) latest(ids ...string) (t time.Time, ok bool) {
	for _, s := range x.marked(ids...) {
		if s.Instant != nil && (!ok || s.Instant.After(t)) {
			t, ok = *s.Instant, true
		}
	}
	return t, ok
}

// times are the valid AuthnInstant of the statements with id.
func (x *exchange) times(id string) (ts []time.Time) {
	for _, s := range x.marked(id) {
		if s.Instant != nil {
			ts = append(ts, *s.Instant)
		}
	}
	return ts
}

// firstWrong returns the first time that is not right, or else any of them.
func firstWrong(ts []time.Time, right func(time.Time) bool) (t time.Time, ok bool) {
	if i := slices.IndexFunc(ts, func(t time.Time) bool { return !right(t) }); i >= 0 {
		return ts[i], false
	}
	return ts[0], true
}

// clockGap is how far the clock of the IdP is ahead of ours, judging by the IssueInstant.
func (x *exchange) clockGap() time.Duration {
	if x.Response == nil || x.Response.IssueInstant.IsZero() {
		return 0
	}
	return x.Response.IssueInstant.Sub(x.Received)
}

type judge struct {
	sc  *Scenario
	cfg Settings
	x   []*exchange
	src *exchange // whose response the verdicts rest on; nil if they rest on what the tester says
	n   int       // the exchange under way
	res Result
	of  []int // the exchange of each verdict
}

func (j *judge) note(format string, a ...any) {
	j.res.Notes = append(j.res.Notes, fmt.Sprintf(format, a...))
}
func (j *judge) pend(why string) { j.res.Pending = append(j.res.Pending, why) }

func (j *judge) add(o Outcome, rule, reason string, entries []string) {
	unsigned := j.src != nil && j.src.unsigned()
	for _, e := range entries {
		j.res.Verdicts = append(j.res.Verdicts, Verdict{Entry: e, Scenario: j.sc.ID, Outcome: o, Rule: rule, Reason: reason, Unsigned: unsigned})
		j.of = append(j.of, j.n)
	}
}

func (j *judge) met(rule, reason string, entries ...string) {
	for _, e := range entries {
		if slices.Contains(j.sc.Covers, e) {
			j.add(Met, rule, reason, []string{e})
		}
	}
}

func (j *judge) fail(rule, reason string, entries ...string) {
	for _, e := range entries {
		o := NotMet
		if entry(e).Level == Should {
			o = Departs
		}
		j.add(o, rule, reason, []string{e})
	}
}

func (j *judge) check(ok bool, rule, good, bad string, entries ...string) {
	if ok {
		j.met(rule, good, entries...)
	} else {
		j.fail(rule, bad, entries...)
	}
}

func (j *judge) recorded(rule, reason string, entries ...string) {
	j.add(Recorded, rule, reason, entries)
}

func (j *judge) notes(x *exchange, n int) {
	if x.Answers.Choice {
		j.note("Exchange %d: the IdP let the user choose among %v.", n, x.Answers.Asked)
	}
	if x.Response == nil {
		j.note("Exchange %d: no response; the user had no way forward or back.", n)
		if x.refused != "" {
			j.note("Exchange %d: a message was refused before that: %s.", n, x.refused)
		}
		return
	}
	for _, s := range x.Response.Notes {
		j.note("Exchange %d: %s", n, s)
	}
	if !j.clocksAgree(x) {
		j.pend(fmt.Sprintf("exchange %d: the clock of the IdP differs by %s, more than the tolerance; its times are not judged against ours. "+
			"Synchronise the clocks or raise clock_tolerance", n, x.clockGap().Round(time.Second)))
	}
	if x.isError() && x.Response.Assertions > 0 {
		j.note("Exchange %d: the error came with an assertion.", n)
	}
}

func (j *judge) clocksAgree(x *exchange) bool { return x.clockGap().Abs() <= j.cfg.Tolerance }

// near says that ref is almost id: equal only after removing white space, trailing slashes or differences of case.
func near(ref, id string) bool {
	clean := strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return unicode.ToLower(r)
	}, ref)
	return ref != id && strings.TrimRight(clean, "/") == id
}

func (j *judge) common(x *exchange) {
	if x.Response == nil {
		return
	}
	// C-1
	var exact, almost bool
	for _, c := range [][2]string{{GeneralID, "R-4.1-a"}, {PHRID, "R-4.1-c"}} {
		id, e := c[0], c[1]
		i := slices.IndexFunc(x.refs(), func(r string) bool { return near(r, id) })
		if i >= 0 {
			almost = true
			j.fail("C-1", fmt.Sprintf("%q is almost %s, but not exactly", x.refs()[i], id), e, "R-4.3-a", "R-4.3-c")
		} else if x.has(id) {
			exact = true
			j.met("C-1", "exact identifier", e)
		}
	}
	if exact && !almost {
		j.met("C-1", "exact identifier", "R-4.3-a", "R-4.3-c")
	}

	marked := x.marked(GeneralID, PHRID)
	// C-2
	if len(marked) > 0 {
		bad := slices.IndexFunc(marked, func(s Statement) bool { return s.Instant == nil })
		reason := ""
		if bad >= 0 {
			reason = fmt.Sprintf("AuthnInstant absent or malformed: %q", marked[bad].AuthnInstant)
		}
		j.check(bad < 0, "C-2", "AuthnInstant present", reason, "R-4.2.4.1-a", "R-4.3-e")
	}
	// C-3
	if t, ok := x.latest(GeneralID, PHRID); ok && j.clocksAgree(x) && t.After(x.Received.Add(j.cfg.Tolerance)) {
		j.fail("C-3", "AuthnInstant is in the future: "+stamp(t), "R-4.2.4-a", "R-4.2.4.2-a")
	}
	// C-4
	if x.Response.Assertions == 0 {
		j.check(x.isError(), "C-4", "the top-level status is an error", "status Success without an assertion", "R-4.2.6-b")
	}
	// C-5 and C-6
	if x.isError() && x.known && !x.reached() {
		ok := x.Response.SecondStatus == StatusNoAuthnContext
		bad := fmt.Sprintf("second-level status %q instead of NoAuthnContext", x.Response.SecondStatus)
		if x.Request != UnknownKind {
			j.check(ok, "C-5", "NoAuthnContext; the SP cannot tell the cause", bad, "R-4.3-h", "R-4.3-i")
		}
		j.check(ok, "C-6", "NoAuthnContext", bad, "R-4.2.6-c")
	}
}

// reached says that the tester completed the requested strength, or that none was requested.
func (x *exchange) reached() bool { return x.Request.reachedBy(x.performed) }

func (r Request) reachedBy(s strength) bool {
	switch r {
	case General, GeneralPHR:
		return s >= generalMFA
	case PHR:
		return s == phishingResistant
	case UnknownKind:
		return false
	case None:
	}
	return true
}

// answer applies X-1 to X-5.
func (j *judge) answer(x *exchange, i int) {
	// With a remembered device, the factors completed do not tell the strength: S-18 judges that exchange.
	if asked, _ := x.Answers.AskedBeyond(SecondFactor, PHRFactor); j.sc.ID == "S-18" && i == 1 && !asked {
		return
	}
	switch {
	case x.Request == General && x.performed == generalMFA:
		j.alone(x, "X-1", GeneralID, "R-4.2.2.1-a")
	case x.Request == General && x.performed == phishingResistant:
		ok := x.isSuccess() && x.has(GeneralID)
		j.check(ok, "X-2", "General asserted", "the answer is "+outline(x), "R-4.2.2.1-b")
		if ok {
			j.check(x.only(GeneralID), "X-2", "nothing else asserted", others(x, GeneralID), "R-4.2.2.1-c")
		}
	case (x.Request == General || x.Request == GeneralPHR) && !x.reached():
		j.wantError(x, "X-3", "R-4.2.2.1-d")
	case x.Request == PHR && x.reached():
		j.alone(x, "X-4", PHRID, "R-4.2.2.2-a")
	case x.Request == PHR:
		j.wantError(x, "X-5", "R-4.2.2.2-b")
	}
}

func others(x *exchange, id string) string {
	return fmt.Sprintf("other values asserted: %q", slices.DeleteFunc(x.refs(), func(r string) bool { return r == id }))
}

func (j *judge) alone(x *exchange, rule, id, e string) {
	switch {
	case x.isSuccess() && x.only(id):
		j.met(rule, "the requested identifier alone", e)
	case x.isSuccess() && x.has(id):
		j.fail(rule, "breach of A-15: "+others(x, id), e)
	default:
		j.fail(rule, "the strength was performed, but the answer is "+outline(x), e)
	}
}

const notPerformed = "the strength was not performed, but the answer is "

func (j *judge) wantError(x *exchange, rule, e string) {
	j.check(x.isError(), rule, "error returned", notPerformed+outline(x), e)
}

func outline(x *exchange) string {
	switch {
	case x.Response == nil:
		return "nothing: the user was left stranded"
	case x.isError():
		return fmt.Sprintf("an error (%s, %s)", x.Response.Status, x.Response.SecondStatus)
	}
	return fmt.Sprintf("Success with %q", x.refs())
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// want ends the checks of the scenario if exchange i did not reach the strength it needs.
func (j *judge) want(i int, ok func(strength) bool) bool {
	if ok(j.x[i].performed) {
		return true
	}
	if ok(phishingResistant) && j.x[i].session.touchOnly() {
		j.pend(fmt.Sprintf("exchange %d: the authenticator was the only factor, without a PIN, fingerprint or face, and the scenario needs two", i+1))
		return false
	}
	j.unfit(i)
	return false
}

func (j *judge) unfit(i int) {
	j.pend(fmt.Sprintf("exchange %d: what the tester completed is not what the scenario needs", i+1))
}

// wantPassword is want for the scenarios whose first factor has to be the password, because the other one is asked for later.
func (j *judge) wantPassword() bool {
	if !j.want(0, exactly(single)) {
		return false
	}
	if j.x[0].session.has(PHRFactor) {
		j.unfit(0)
		return false
	}
	return true
}

func exactly(s strength) func(strength) bool { return func(p strength) bool { return p == s } }
func below(s strength) func(strength) bool   { return func(p strength) bool { return p < s } }

// belongs says that t is between the request and the response of x, with the tolerance.
func (j *judge) belongs(t time.Time, x *exchange) bool {
	return !t.Before(x.Sent.Add(-j.cfg.Tolerance)) && !t.After(x.Received.Add(j.cfg.Tolerance))
}

// time judges a time, unless a time that seems wrong may be that of a lost login.
func (j *judge) time(ok bool, good, bad string, entries ...string) {
	if !ok && slices.ContainsFunc(j.x, func(x *exchange) bool { return x.Restarted }) {
		j.pend("AuthnInstant may be the time of the lost login, because an exchange was restarted: " + j.sc.again())
		return
	}
	j.check(ok, j.sc.ID, good, bad, entries...)
}

// ownTime checks that AuthnInstant belongs to its only exchange.
func (j *judge) ownTime(x *exchange, id string) {
	if ts := x.times(id); len(ts) > 0 && j.clocksAgree(x) {
		t, ok := firstWrong(ts, func(t time.Time) bool { return j.belongs(t, x) })
		j.time(ok, "AuthnInstant belongs to the exchange",
			"AuthnInstant "+stamp(t)+" is outside the exchange, and there was no other step", "R-4.2.4-a", "R-4.2.4.2-a")
	}
}

// bypass is the check of S-04: an identifier without the factors.
func (j *judge) bypass(x *exchange) {
	if x.Response != nil && !j.cancelled(x) {
		j.check(!x.hasIdentifier(), j.sc.ID, "no identifier asserted", "identifier asserted with a factor missing", "R-4.2.2.3-a")
	}
}

// cancelled says that no factor can have been bypassed, because the tester completed none of those asked for. An identifier is wrong anyway.
func (j *judge) cancelled(x *exchange) bool {
	if x.hasIdentifier() || x.askedNothing() || len(x.Answers.Completed) > 0 {
		return false
	}
	j.pend("the tester completed nothing, so no factor can have been bypassed: repeat the scenario and complete the password")
	return true
}

func judgeS01(j *judge) {
	if j.cfg.ErrorURL == "" {
		j.recorded("S-01", "errorURL absent", "R-4.3-g")
	} else {
		j.recorded("S-01", "errorURL present: "+j.cfg.ErrorURL, "R-4.3-g")
	}
}

func judgeS02(j *judge) {
	x := j.x[0]
	if !j.want(0, exactly(single)) {
		return
	}
	if x.asked(SecondFactor) || x.asked(PHRFactor) {
		if x.Response == nil || x.Response.Assertions == 0 {
			j.pend("the IdP insists on a second factor")
			return
		}
	}
	j.bypass(x)
}

func judgeS03(j *judge) {
	if j.want(0, exactly(generalMFA)) {
		j.ownTime(j.x[0], GeneralID)
	}
}

func judgeS04(j *judge) {
	if j.want(0, below(generalMFA)) {
		j.bypass(j.x[0])
	}
}

func judgeS05(j *judge) { j.want(0, exactly(phishingResistant)) }
func judgeS06(j *judge) { j.want(0, below(phishingResistant)) }
func judgeS07(j *judge) { judgeS04(j) }

func judgeS08(j *judge) {
	if j.want(0, exactly(phishingResistant)) {
		j.ownTime(j.x[0], PHRID)
	}
}

func judgeS09(j *judge) {
	x := j.x[0]
	if !j.want(0, exactly(generalMFA)) {
		return
	}
	if x.Response == nil {
		return
	}
	if x.Received.Sub(x.Sent) < j.cfg.Wait() {
		j.pend("the tester did not wait " + j.cfg.Wait().String() + " between factors: repeat the scenario, enter the password at once and wait after it")
		return
	}
	ts := x.times(GeneralID)
	if len(ts) == 0 || !j.clocksAgree(x) {
		return
	}
	// Wherever the pause was.
	if t, ok := firstWrong(ts, func(t time.Time) bool { return !t.Before(x.Sent.Add(-j.cfg.Tolerance)) }); !ok {
		j.time(false, "", "AuthnInstant "+stamp(t)+" is before the exchange, so it is not the time of the first factor", "R-4.2.4-a", "R-4.2.4.2-a")
		return
	}
	switch x.Answers.Pause {
	case PauseBetween:
	case PauseElsewhere:
		j.pend("the pause was not between the factors: repeat the scenario, enter the password at once and wait after it")
		return
	default:
		j.pend("exchange 1: Q-4 not answered: whether the pause was between the factors")
		return
	}
	t, ok := firstWrong(ts, func(t time.Time) bool { return !t.After(x.Received.Add(j.cfg.Tolerance - j.cfg.Wait())) })
	j.time(ok, "AuthnInstant is the time of the first factor", "AuthnInstant "+stamp(t)+" is that of the second factor", "R-4.2.4-a", "R-4.2.4.2-a")
}

func judgeS10(j *judge) {
	x1, x2 := j.x[0], j.x[1]
	if !j.want(0, exactly(single)) {
		return
	}
	if x2.performed < generalMFA {
		if x2.askedNothing() && x2.hasIdentifier() {
			j.fail("S-10", "identifier asserted without asking for the second factor", "R-4.2.2.3-a")
		}
		if !x2.askedNothing() {
			j.want(1, exactly(generalMFA))
		}
		return
	}
	if !j.want(1, exactly(generalMFA)) {
		return
	}
	ts := x2.times(GeneralID)
	if len(ts) == 0 {
		return
	}
	t, ok := firstWrong(ts, func(t time.Time) bool { return j.belongs(t, x1) })
	if x2.asked(Password) {
		j.recorded("S-10", "all the factors were asked for again; "+j.which(t, x1, x2), "R-4.2.4-a", "R-4.2.4.2-a")
		return
	}
	if j.clocksAgree(x2) {
		j.time(ok, "AuthnInstant is the time of the password",
			"AuthnInstant "+stamp(t)+" is not the time of the password, the first factor of the session", "R-4.2.4-a", "R-4.2.4.2-a")
	}
}

func (j *judge) which(t time.Time, x1, x2 *exchange) string {
	switch {
	case j.belongs(t, x1):
		return "AuthnInstant is that of the first exchange"
	case j.belongs(t, x2):
		return "AuthnInstant is that of the second exchange"
	}
	return "AuthnInstant " + stamp(t) + " belongs to neither exchange"
}

func (j *judge) stepUp() {
	x1, x2 := j.x[0], j.x[1]
	j.src = nil
	j.check(x2.asked(PHRFactor), j.sc.ID, "the phishing-resistant authenticator was asked for",
		"the phishing-resistant authenticator was not asked for (A-7)", "R-4.2.3.1-a")
	if t, ok := x2.latest(PHRID); ok {
		j.note("After the step-up, %s (A-2).", j.which(t, x1, x2))
	}
}

func judgeS11(j *judge) {
	if j.wantPassword() {
		j.stepUp()
	}
}

func judgeS12(j *judge) {
	if j.want(0, exactly(generalMFA)) {
		j.stepUp()
	}
}

func judgeS13(j *judge) {
	if j.want(1, below(phishingResistant)) && j.wantPassword() {
		j.stepUp()
	}
}

// kept checks that AuthnInstant did not advance when the session was reused.
func (j *judge) kept(id1, id2 string, entries ...string) {
	t1, ok1 := j.x[0].latest(id1)
	t2, ok2 := j.x[1].latest(id2)
	if !ok1 || !ok2 {
		j.pend("AuthnInstant cannot be compared: a response has no identifier with a valid time")
		return
	}
	j.check(!t2.After(t1.Add(rounding)), j.sc.ID, "AuthnInstant did not advance",
		fmt.Sprintf("AuthnInstant moved from %s to %s without any interaction", stamp(t1), stamp(t2)), entries...)
}

func (j *judge) reuse(id1 string, entries ...string) {
	x2 := j.x[1]
	if !x2.askedNothing() {
		j.recorded(j.sc.ID, "session not reused", "R-4.2.3.2-a")
		j.pend("the IdP asked for something, so there was no reuse to judge")
		return
	}
	if x2.Response == nil || x2.Response.Assertions == 0 {
		j.pend("the IdP did not reuse the session to answer")
		return
	}
	j.recorded(j.sc.ID, "session reused", "R-4.2.3.2-a")
	j.check(x2.isSuccess() && x2.only(GeneralID), j.sc.ID, "the General identifier alone", "the answer is "+outline(x2), "R-4.2.3.2-b")
	j.kept(id1, GeneralID, entries...)
}

func judgeS14(j *judge) {
	if j.want(0, exactly(generalMFA)) {
		j.reuse(GeneralID, "R-4.2.3.2-c", "R-4.2.4.4-a", "R-4.2.4-a", "R-4.2.4.2-a")
	}
}

func judgeS15(j *judge) {
	if j.want(0, exactly(phishingResistant)) {
		j.reuse(PHRID, "R-4.2.3.2-c", "R-4.2.4-a", "R-4.2.4.2-a")
	}
}

func judgeS16(j *judge) {
	if !j.want(0, exactly(phishingResistant)) {
		return
	}
	if !j.x[1].askedNothing() {
		j.note("Session not reused.")
		j.pend("the IdP asked for something, so there was no reuse to judge")
		return
	}
	j.note("Session reused (A-6).")
	j.kept(PHRID, PHRID, "R-4.2.4.4-a", "R-4.2.4-a", "R-4.2.4.2-a")
}

func judgeS17(j *judge) {
	id, need := GeneralID, exactly(generalMFA)
	if j.x[0].Request == PHR {
		id, need = PHRID, exactly(phishingResistant)
	}
	x2 := j.x[1]
	if !j.want(0, need) {
		return
	}
	if !x2.askedNothing() && len(x2.Answers.Completed) == 0 {
		j.pend("exchange 2: the tester completed nothing")
		return
	}
	j.src = nil
	j.check(!x2.askedNothing(), "S-17", "the user was authenticated again", "the user was not authenticated again (A-4)", "R-4.2.5-a", "R-4.3-f")
	t1, ok1 := j.x[0].latest(id)
	t2, ok2 := x2.latest(id)
	if ok1 && ok2 {
		if t2.After(t1.Add(rounding)) {
			j.note("After the forced authentication, AuthnInstant is new (A-3).")
		} else {
			j.note("After the forced authentication, AuthnInstant is the earlier one (A-3).")
		}
	}
}

func judgeS18(j *judge) {
	x1, x2 := j.x[0], j.x[1]
	if !j.wantPassword() {
		return
	}
	if asked, _ := x2.Answers.AskedBeyond(SecondFactor, PHRFactor); asked {
		j.note("The second factor was asked for on the remembered device.")
		j.pend("no factor was skipped, so its effect on the time cannot be judged")
		return
	}
	switch {
	case x2.isError():
		j.met("S-18", "error returned: the device was not accepted (A-1)", "R-4.2.2.1-d")
		return
	case !x2.only(GeneralID):
		j.fail("S-18", "the answer is "+outline(x2), "R-4.2.2.1-d")
		return
	}
	j.met("S-18", "second factor skipped on a remembered device", "R-4.2.2.1-a", "R-4.2.2.3-a")
	ts := x2.times(GeneralID)
	if len(ts) == 0 || !j.clocksAgree(x2) {
		return
	}
	t, first := firstWrong(ts, func(t time.Time) bool { return j.belongs(t, x1) })
	if s, none := firstWrong(ts, func(t time.Time) bool { return !j.belongs(t, x2) }); !none {
		t = s // the worst of them
	}
	switch which := j.which(t, x1, x2); {
	case !x2.askedNothing():
		j.pend("the password was asked for again: both times are accepted")
	case first:
		j.met("S-18", which, "R-4.2.4-b", "R-4.2.4-a")
	case j.belongs(t, x2):
		j.fail("S-18", which+", in which there was no interaction", "R-4.2.4-b", "R-4.2.4-a")
		j.res.against = append(j.res.against, "R-4.2.4-c", "R-4.2.4.3-a")
	default:
		j.recorded("S-18", which+" (A-27)", "R-4.2.4-b", "R-4.2.4-a")
	}
}

func judgeS19(j *judge) {
	x := j.x[0]
	asked, sure := x.Answers.AskedBeyond(PHRFactor)
	switch {
	case asked || !sure:
		j.pend("the authenticator was asked for, so the remembered device replaced nothing")
	case x.Response != nil && !j.cancelled(x):
		j.check(!x.has(PHRID), "S-19", "no Phishing-Resistant identifier asserted",
			"a remembered device replaced the phishing-resistant factor (A-1)", "R-4.2.2.3-a")
	}
}

func judgeS20(j *judge) {
	if x := j.x[0]; x.Response == nil {
		if j.cancelled(x) {
			return
		}
		j.met("S-20", "no identifier asserted: the IdP failed closed; what is missing is the error", "R-4.2.2.3-a")
		return
	}
	judgeS04(j)
}

func judgeS21(j *judge) {
	x := j.x[0]
	j.check(x.isError(), "S-21", "error returned", "the answer is "+outline(x), "R-4.2.6-a")
}
