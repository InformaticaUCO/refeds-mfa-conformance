package server

import (
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/suite"
)

// finding is one problem of the IdP: the failing verdicts that share a cause, over scenarios and requirements.
type finding struct {
	problem
	ID        string // anchor
	Outcome   suite.Outcome
	Look      string
	Rows      []row
	Scenarios []string
	Entries   []string
	Verdicts  []suite.Verdict
	Unsigned  bool
}

// row says what happened in an exchange.
type row struct {
	Scenario  string
	Asked     string // by the test
	Completed string // by the user
	Answer    string
	Values    []value
	Note      string
	Unsigned  bool

	x        *suite.Exchange
	done     []suite.Factor // in the session, with those of x
	verified bool           // the authenticator asked for a PIN, fingerprint or face
	at       time.Time      // the AuthnInstant that was judged
}

// Success says that the IdP answered so.
func (w row) Success() bool { return !isError(w.x) }

// Example is the exchange that the page shows, or nil.
func (f *finding) Example() *row {
	if len(f.Rows) == 0 {
		return nil
	}
	return &f.Rows[0]
}

// Also has the scenarios that show the same as the example.
func (f *finding) Also() []string {
	if len(f.Rows) == 0 {
		return f.Scenarios
	}
	return slices.DeleteFunc(slices.Clone(f.Scenarios), func(id string) bool { return id == f.Rows[0].Scenario })
}

// value is what an answer asserts. It has a name only if it is an identifier of the profile.
type value struct{ Name, Raw string }

// evidence is the exchange behind a verdict.
type evidence struct {
	scenario  string
	x         *suite.Exchange
	previous  *suite.Exchange // nil in the first one
	earlier   []suite.Factor  // completed before x in the session
	verified  bool            // in the session, the authenticator asked for a PIN, fingerprint or face
	tolerance time.Duration
	misspelt  []string // the identifiers that C-1 found misspelt in x
	refused   string   // why a message was refused before the user gave up
	at        time.Time
}

func (e evidence) done() []suite.Factor { return slices.Concat(e.earlier, e.x.Answers.Completed) }
func (e evidence) asked(f suite.Factor) bool {
	if e.scenario == "S-19" {
		asked, sure := e.x.Answers.AskedBeyond(f)
		return asked || !sure
	}
	return slices.Contains(e.x.Answers.Asked, f)
}

func isFailure(o suite.Outcome) bool { return o == suite.NotMet || o == suite.Departs }

// newFindings puts every failing verdict in exactly one finding, the most serious first.
func newFindings(r *suite.Report) []finding {
	byKey := map[string]*finding{}
	var found []*finding
	for _, s := range r.Scenarios {
		all := evidenceOf(r, s)
		for i, v := range s.Verdicts {
			if !isFailure(v.Outcome) {
				continue
			}
			e := all[i]
			p, id := problem{Title: capital(uncited(v.Reason)), Should: "Follow the requirements below."}, ""
			if e.x != nil {
				e.at = judgedTime(e.x, v)
				id = kind(e, v)
			}
			if known, ok := problems[id]; ok {
				p = known
			} else {
				id = fmt.Sprintf("other-%d", len(found)+1)
			}
			f := byKey[id]
			if f == nil {
				f = &finding{problem: p, ID: "problem-" + id, Outcome: suite.Departs}
				byKey[id] = f
				found = append(found, f)
			}
			f.add(v, e)
		}
	}
	rank := func(f *finding) int {
		if i := slices.IndexFunc(problemList, func(p problem) bool { return p.Kind == f.Kind }); i >= 0 {
			return i
		}
		return len(problemList)
	}
	slices.SortStableFunc(found, func(a, b *finding) int {
		if a.Outcome != b.Outcome {
			return slices.Index(severity, a.Outcome) - slices.Index(severity, b.Outcome)
		}
		return rank(a) - rank(b)
	})
	out := make([]finding, 0, len(found))
	for _, f := range found {
		if f.look != nil {
			f.Look = f.look(f.Rows)
		}
		slices.SortFunc(f.Entries, func(a, b string) int { return entryIndex(a) - entryIndex(b) })
		out = append(out, *f)
	}
	return out
}

func entryIndex(id string) int {
	return slices.IndexFunc(suite.Catalogue, func(e suite.Entry) bool { return e.ID == id })
}

func (f *finding) add(v suite.Verdict, e evidence) {
	f.Verdicts = append(f.Verdicts, v)
	f.Unsigned = f.Unsigned || v.Unsigned
	if v.Outcome == suite.NotMet {
		f.Outcome = suite.NotMet
	}
	if !slices.Contains(f.Scenarios, v.Scenario) {
		f.Scenarios = append(f.Scenarios, v.Scenario)
	}
	if !slices.Contains(f.Entries, v.Entry) {
		f.Entries = append(f.Entries, v.Entry)
	}
	if e.x == nil {
		return
	}
	i := slices.IndexFunc(f.Rows, func(w row) bool { return w.x == e.x })
	if i < 0 {
		i = len(f.Rows)
		w := newRow(e)
		if f.note != nil {
			w.Note = f.note(e)
		}
		f.Rows = append(f.Rows, w)
	}
	f.Rows[i].Unsigned = f.Rows[i].Unsigned || v.Unsigned
}

// evidenceOf finds the exchange behind each verdict. The judge goes through the exchanges in order, so judging the
// first ones alone tells how many verdicts come from them.
func evidenceOf(r *suite.Report, s suite.ScenarioReport) []evidence {
	out := make([]evidence, len(s.Verdicts))
	sc := suite.Find(s.ID)
	if sc == nil || len(s.Exchanges) == 0 {
		return out
	}
	sc, _ = sc.For(r.Declarations)
	tolerance, _ := time.ParseDuration(r.Tolerance)
	settings := suite.Settings{Declarations: r.Declarations, Tolerance: tolerance}
	from := 0
	for i, e := range session(s, tolerance) {
		to := len(s.Verdicts)
		if i < len(s.Exchanges)-1 {
			to = min(to, len(sc.Judge(settings, s.Exchanges[:i+1]).Verdicts))
		}
		if e.x.Answers == nil {
			from = to
			continue
		}
		for _, v := range s.Verdicts[from:to] {
			if v.Rule == "C-1" && isFailure(v.Outcome) {
				e.misspelt = append(e.misspelt, misspelt(v))
			}
		}
		for k := from; k < to; k++ {
			out[k] = e
		}
		from = to
	}
	return out
}

// misspelt tells the identifier of a failure of C-1, which some of its requirements do not.
func misspelt(v suite.Verdict) string {
	if strings.Contains(v.Reason, "almost "+suite.PHRID+",") {
		return suite.PHRID
	}
	return suite.GeneralID
}

// session returns the exchanges with what was completed before each.
func session(s suite.ScenarioReport, tolerance time.Duration) []evidence {
	var out []evidence
	var earlier []suite.Factor
	var previous *suite.Exchange
	verified := false
	for _, x := range s.Exchanges {
		x, refused := x.Effective()
		if a := x.Answers; a != nil && a.Verification == suite.Verified && slices.Contains(a.Completed, suite.PHRFactor) {
			verified = true
		}
		out = append(out, evidence{scenario: s.ID, x: x, previous: previous, earlier: earlier, verified: verified, tolerance: tolerance, refused: refused})
		if x.Answers != nil {
			earlier = slices.Concat(earlier, x.Answers.Completed)
		}
		previous = x
	}
	return out
}

// wanted is the identifier that a right answer carries once the strength is reached.
func wanted(x *suite.Exchange) string {
	switch x.Request {
	case suite.General:
		return suite.GeneralID
	case suite.PHR:
		return suite.PHRID
	case suite.None, suite.GeneralPHR, suite.UnknownKind:
	}
	return ""
}

func phrDone(done []suite.Factor, verified bool) bool {
	return slices.Contains(done, suite.PHRFactor) && (verified || slices.Contains(done, suite.Password))
}

func generalDone(done []suite.Factor, verified bool) bool {
	return phrDone(done, verified) || slices.Contains(done, suite.Password) && slices.Contains(done, suite.SecondFactor)
}

func refs(x *suite.Exchange) (out []string) {
	if x.Response == nil {
		return nil
	}
	for _, s := range x.Response.Statements {
		for _, r := range s.ClassRefs {
			if !slices.Contains(out, r) {
				out = append(out, r)
			}
		}
	}
	return out
}

func asserted(x *suite.Exchange, id string) bool { return slices.Contains(refs(x), id) }

func isError(x *suite.Exchange) bool {
	return x.Response != nil && x.Response.Status != suite.StatusSuccess
}

// kind names the problem behind a failing verdict, or is empty if there is no text for it.
func kind(e evidence, v suite.Verdict) string {
	if strings.HasPrefix(v.Reason, suite.WrongAnyway) {
		if e.x.Response != nil && e.x.Response.Assertions == 0 {
			return "empty"
		}
		return "either"
	}
	switch v.Rule {
	case "C-1":
		return "misspelt-" + strengthName(misspelt(v))
	case "C-2":
		return timeMissing(e.x)
	case "C-3":
		return "time-future"
	case "C-4":
		return "empty"
	case "C-5", "C-6":
		if e.x.Request == suite.UnknownKind {
			return "code-unknown"
		}
		return "code"
	case "X-1", "X-2", "X-4":
		return performed(e, wanted(e.x))
	case "X-3", "X-5", "S-02", "S-04", "S-07", "S-19", "S-20":
		return notPerformed(e, false)
	case "S-03", "S-08", "S-09":
		return timeKind(e)
	case "S-10":
		if v.Entry == "R-4.2.2.3-a" {
			return notPerformed(e, false)
		}
		return timeKind(e)
	case "S-11", "S-12", "S-13":
		if asserted(e.x, suite.PHRID) && !isError(e.x) {
			return "stepup-claimed"
		}
		return "stepup"
	case "S-14", "S-15", "S-16":
		if v.Entry == "R-4.2.3.2-b" {
			return performed(e, suite.GeneralID)
		}
		return "time-reuse"
	case "S-17":
		return "forced"
	case "S-18":
		if v.Entry == "R-4.2.2.1-d" {
			return notPerformed(e, true)
		}
		return "time-remembered"
	case "S-21":
		switch {
		case e.x.Response == nil:
			return "stranded-unknown"
		case e.x.Response.Assertions == 0:
			return "empty"
		}
		return "unknown"
	}
	return ""
}

func strengthName(id string) string {
	if id == suite.PHRID {
		return "phr"
	}
	return "general"
}

// performed names what is wrong in the answer to a strength that was performed.
func performed(e evidence, id string) string {
	x, name, other := e.x, strengthName(id), suite.PHRID
	if id == suite.PHRID {
		other = suite.GeneralID
	}
	switch {
	case x.Response == nil:
		return "stranded-done"
	case isError(x):
		return "error-" + name
	case x.Response.Assertions == 0:
		return "empty"
	case asserted(x, suite.PHRID) && !phrDone(e.done(), e.verified):
		return "false-phr"
	case asserted(x, id):
		return extra(x, id, other)
	case slices.Contains(e.misspelt, id) && len(refs(x)) == 1:
		return "misspelt-" + name
	case asserted(x, other):
		return strengthName(other) + "-for-" + name
	}
	return "missing-" + name
}

func extra(x *suite.Exchange, id, other string) string {
	if rs := refs(x); len(rs) == 2 && slices.Contains(rs, id) && slices.Contains(rs, other) {
		return "extra-" + strengthName(other)
	}
	return "extra-other"
}

// notPerformed names what is wrong in the answer when a factor is missing. General MFA may rest on a remembered device.
func notPerformed(e evidence, remembered bool) string {
	x, done := e.x, e.done()
	switch {
	case x.Response == nil:
		return "stranded"
	case x.Response.Assertions == 0:
		return "empty"
	case asserted(x, suite.PHRID) && !phrDone(done, e.verified):
		switch {
		case e.asked(suite.PHRFactor) || isError(x):
		case e.scenario == "S-19":
			return "remembered-phr"
		case e.scenario == "S-11" || e.scenario == "S-12" || e.scenario == "S-13":
			return "stepup-claimed"
		}
		return "false-phr"
	case asserted(x, suite.GeneralID) && remembered:
		return "extra-other"
	case asserted(x, suite.GeneralID) && !generalDone(done, e.verified):
		return "false-general"
	case remembered && slices.Contains(e.misspelt, suite.GeneralID) && len(refs(x)) == 1:
		return "misspelt-general"
	case x.Request == suite.PHR:
		return "downgrade-phr"
	}
	return "downgrade-general"
}

func marked(s suite.Statement) bool {
	return slices.Contains(s.ClassRefs, suite.GeneralID) || slices.Contains(s.ClassRefs, suite.PHRID)
}

func timeMissing(x *suite.Exchange) string {
	for _, s := range x.Response.Statements {
		if marked(s) && s.Instant == nil && s.AuthnInstant != "" {
			return "time-unreadable"
		}
	}
	return "time-absent"
}

// instant is the last time of the statements with an identifier, as in the judge.
func instant(x *suite.Exchange) (t time.Time) {
	if x.Response == nil {
		return t
	}
	for _, s := range x.Response.Statements {
		if marked(s) && s.Instant != nil && s.Instant.After(t) {
			t = *s.Instant
		}
	}
	return t
}

// judgedTime is the time that the reason of the verdict gives, or the last one.
func judgedTime(x *suite.Exchange, v suite.Verdict) time.Time {
	if x.Response != nil {
		for _, s := range x.Response.Statements {
			if marked(s) && s.Instant != nil && strings.Contains(v.Reason, s.Instant.UTC().Format(time.RFC3339)) {
				return *s.Instant
			}
		}
	}
	return instant(x)
}

func (e evidence) sessionStart() time.Time {
	if e.previous != nil {
		return e.previous.Sent
	}
	return e.x.Sent
}

func timeKind(e evidence) string {
	switch t := e.at; {
	case t.After(e.x.Received.Add(e.tolerance)):
		return "time-future"
	case t.Before(e.sessionStart().Add(-e.tolerance)):
		return "time-early"
	}
	return "time-later"
}

var factorNames = map[suite.Factor]string{
	suite.Password: "the password", suite.SecondFactor: "the second factor", suite.PHRFactor: "the phishing-resistant authenticator",
}

func inWords(fs []suite.Factor, last string) string {
	var names []string
	for _, f := range suite.Factors {
		if slices.Contains(fs, f) {
			names = append(names, factorNames[f])
		}
	}
	if len(names) < 2 {
		return strings.Join(names, "")
	}
	return strings.Join(names[:len(names)-1], ", ") + " " + last + " " + names[len(names)-1]
}

func capital(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

var requestNames = map[suite.Request]string{
	suite.None: "No strength in particular", suite.General: "General MFA", suite.PHR: "Phishing-Resistant MFA",
	suite.GeneralPHR: "General or Phishing-Resistant MFA", suite.UnknownKind: "A strength that does not exist",
}

func newRow(e evidence) row {
	x := e.x
	w := row{Scenario: e.scenario, Asked: requestNames[x.Request], Answer: "No answer yet", x: x, at: e.at}
	if e.previous != nil {
		again := ", in the same session"
		if x.Request == e.previous.Request {
			again = ", again in the same session"
		}
		w.Asked += again
	}
	if x.ForceAuthn {
		w.Asked += ", forcing a new authentication"
	}
	w.Completed = "Not answered by the tester"
	if a := x.Answers; a != nil && a.Asked != nil {
		w.done, w.verified = e.done(), e.verified
		w.Completed = completed(a)
		if e.previous != nil && len(e.earlier) > 0 {
			w.Completed += " Earlier in the session: " + inWords(e.earlier, "and") + "."
		}
	}
	if x.Restarted {
		w.Completed += " An earlier login was lost."
	}
	o := x.Response
	switch {
	case o == nil:
		if x.Answers.Abandoned() {
			w.Answer = "Nothing: the user was left with no way forward or back"
			if x.Answers.WayOut == nil || *x.Answers.WayOut {
				w.Answer = "Nothing: the user stopped"
			}
			if e.refused != "" {
				w.Answer += ", after a message that the suite refused: " + e.refused
			}
		}
		return w
	case o.Refusal != "":
		w.Answer = "Refused by the suite: " + o.Refusal
		return w
	case isError(x):
		w.Answer = "Error: " + short(o.Status) + ", " + short(o.SecondStatus)
		if o.SecondStatus == "" {
			w.Answer = "Error: " + short(o.Status) + ", with no second-level code"
		}
	case o.Assertions == 0:
		w.Answer = "Success, without an assertion"
	default:
		w.Answer = "Success"
	}
	w.Unsigned = !o.Signed && (isError(x) || o.Assertions == 0)
	for _, r := range refs(x) {
		name := ""
		switch r {
		case suite.GeneralID:
			name = "General MFA"
		case suite.PHRID:
			name = "Phishing-Resistant MFA"
		}
		w.Values = append(w.Values, value{name, r})
	}
	return w
}

func completed(a *suite.Answers) string {
	var declined []suite.Factor
	for _, f := range a.Asked {
		if !slices.Contains(a.Completed, f) {
			declined = append(declined, f)
		}
	}
	did, missed := inWords(a.Completed, "and"), inWords(declined, "or")
	if used := a.Verification.UsedAs(); used != "" && slices.Contains(a.Completed, suite.PHRFactor) && !slices.Contains(a.Completed, suite.Password) {
		did += " " + used
	}
	switch {
	case len(a.Asked) == 0 && did == "":
		return "Nothing: the IdP did not ask."
	case a.Choice && did != "":
		return capital(did) + ", chosen among what the IdP offered."
	case a.Choice:
		return "Nothing of what the IdP offered: " + missed + "."
	case missed == "":
		return capital(did) + "."
	case did == "":
		return "Nothing: not " + missed + ", which the IdP asked for."
	}
	return capital(did) + ", but not " + missed + ", which the IdP asked for."
}

// short leaves out the prefix of the status codes of SAML, and nothing of any other.
func short(status string) string {
	return strings.TrimPrefix(status, "urn:oasis:names:tc:SAML:2.0:status:")
}

// clockTimes writes the times without the date if they are all of the day of the request.
func clockTimes(x *suite.Exchange, ts ...time.Time) []string {
	layout := "15:04:05"
	for _, t := range ts {
		if t.UTC().Format(time.DateOnly) != x.Sent.UTC().Format(time.DateOnly) {
			layout = time.DateTime
		}
	}
	var out []string
	for _, t := range ts {
		out = append(out, t.UTC().Format(layout))
	}
	return out
}

func span(d time.Duration) string { return d.Abs().Round(time.Second).String() }

func noteTime(e evidence) string {
	t := e.at
	at := "AuthnInstant is " + clockTimes(e.x, t)[0] + " UTC, "
	switch start := e.sessionStart(); {
	case t.After(e.x.Received.Add(e.tolerance)):
		return at + span(t.Sub(e.x.Received)) + " after the answer arrived."
	case t.Before(start):
		return at + span(start.Sub(t)) + " before the login started."
	default:
		return at + span(t.Sub(start)) + " after the login started."
	}
}

func noteMoved(e evidence) string {
	ts := clockTimes(e.x, instant(e.previous), e.at)
	return "AuthnInstant moved from " + ts[0] + " to " + ts[1] + " UTC."
}

func noteUnreadable(e evidence) string {
	for _, s := range e.x.Response.Statements {
		if marked(s) && s.Instant == nil && s.AuthnInstant != "" {
			return fmt.Sprintf("AuthnInstant is %q.", s.AuthnInstant)
		}
	}
	return ""
}

// wholeHours says that every time would be right with the same offset of whole hours, as with a wrong time zone.
func wholeHours(rows []row) bool {
	same := 0.0
	for _, w := range rows {
		t := w.at
		off := t.Sub(w.x.Received)
		if t.Before(w.x.Sent) {
			off = t.Sub(w.x.Sent)
		}
		h := math.Round(off.Hours())
		if fixed := t.Add(-time.Duration(h) * time.Hour); h == 0 || math.Abs(h) > 14 || same != 0 && h != same || fixed.Before(w.x.Sent.Add(-time.Minute)) || fixed.After(w.x.Received.Add(time.Minute)) {
			return false
		}
		same = h
	}
	return same != 0
}
