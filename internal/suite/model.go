package suite

import (
	"slices"
	"time"
)

// Identifiers of the profile (§4.1).
const (
	GeneralID = "https://refeds.org/profile/mfa"
	PHRID     = "https://refeds.org/profile/mfa/phr"
	UnknownID = "https://refeds-mfa-conformance.invalid/unknown"
)

// Status codes of SAML that the checks need.
const (
	StatusSuccess        = "urn:oasis:names:tc:SAML:2.0:status:Success"
	StatusNoAuthnContext = "urn:oasis:names:tc:SAML:2.0:status:NoAuthnContext"
)

// Request is the name of a request in docs/scenarios.md.
type Request string

// Requests of the suite.
const (
	None        Request = "none"
	General     Request = "mfa"
	PHR         Request = "phr"
	GeneralPHR  Request = "mfa+phr"
	UnknownKind Request = "unknown"
)

// Contexts returns the class references of the request.
func (r Request) Contexts() []string {
	switch r {
	case General:
		return []string{GeneralID}
	case PHR:
		return []string{PHRID}
	case GeneralPHR:
		return []string{GeneralID, PHRID}
	case UnknownKind:
		return []string{UnknownID}
	}
	return nil
}

// Factor is something the IdP asks for (Q-1).
type Factor string

// Factors of Q-1.
const (
	Password     Factor = "password"
	SecondFactor Factor = "second-factor"
	PHRFactor    Factor = "phishing-resistant"
)

// Factors lists the valid answers to Q-1.
var Factors = []Factor{Password, SecondFactor, PHRFactor}

// Verification is the answer to Q-3: whether the authenticator asked for a PIN, fingerprint or face. Empty if not answered.
type Verification string

// Answers to Q-3.
const (
	Verified            Verification = "yes"
	NotVerified         Verification = "no"
	VerificationUnknown Verification = "unknown"
)

// Pause is the answer to Q-4: where the user waited in S-09. Empty if not answered.
type Pause string

// Answers to Q-4.
const (
	PauseBetween   Pause = "between"
	PauseElsewhere Pause = "elsewhere" // or not sure
)

// Answers to the questions. The pointers are nil when not answered.
type Answers struct {
	Asked       []Factor `json:"asked"`
	Completed   []Factor `json:"completed"`
	Choice      bool     `json:"choice,omitempty"` // Asked are alternatives
	StillTrying *bool    `json:"still_trying,omitempty"`
	WayOut      *bool    `json:"way_out,omitempty"`

	Verification Verification `json:"user_verification,omitempty"` // of the phishing-resistant authenticator
	Pause        Pause        `json:"pause,omitempty"`
}

// Abandoned says that the user stopped and no response is expected.
func (a *Answers) Abandoned() bool { return a != nil && a.StillTrying != nil && !*a.StillTrying }

// AskedBeyond says whether the IdP asked for one of fs, not counting the alternatives to the password if the user chose the password.
// With more than one left unused, it is not sure: they may be alternatives of a second step.
func (a *Answers) AskedBeyond(fs ...Factor) (asked, sure bool) {
	unused := 0
	for _, f := range a.Asked {
		if f != Password && !slices.Contains(a.Completed, f) {
			unused++
		}
	}
	onlyPassword := len(a.Completed) > 0 && !slices.ContainsFunc(a.Completed, func(f Factor) bool { return f != Password })
	if a.Choice && unused > 0 && onlyPassword {
		return false, unused == 1
	}
	return slices.ContainsFunc(fs, func(f Factor) bool { return slices.Contains(a.Asked, f) }), true
}

// Statement is an <AuthnStatement>. AuthnInstant is the text received; Instant is nil if absent or malformed.
type Statement struct {
	Assertion    string     `json:"assertion"`
	ClassRefs    []string   `json:"class_refs"`
	AuthnInstant string     `json:"authn_instant"`
	Instant      *time.Time `json:"-"`
}

// Observation is what the SP read in a response.
type Observation struct {
	Refusal      string      `json:"refusal,omitempty"` // SAML fault: the exchange is not judged
	Notes        []string    `json:"notes,omitempty"`
	Signed       bool        `json:"response_signed"`
	Status       string      `json:"status"`
	SecondStatus string      `json:"second_level_status"`
	IssueInstant time.Time   `json:"issue_instant"`
	Assertions   int         `json:"assertions"`
	Statements   []Statement `json:"statements"`
	Raw          string      `json:"xml"`
}

// Exchange is one request and its answer.
type Exchange struct {
	ID         string       `json:"id"`
	Request    Request      `json:"request"`
	ForceAuthn bool         `json:"force_authn"`
	RequestID  string       `json:"request_id,omitempty"`
	RequestXML string       `json:"request_xml,omitempty"`
	Restarted  bool         `json:"restarted,omitempty"` // an earlier login of this exchange was lost
	Sent       time.Time    `json:"sent,omitzero"`
	Received   time.Time    `json:"received,omitzero"`
	Response   *Observation `json:"response,omitempty"`
	Answers    *Answers     `json:"answers,omitempty"`
}

// Finished says that nothing more is expected from the IdP. A refused message settles nothing.
func (x *Exchange) Finished() bool { return x.Answered() || x.Answers.Abandoned() }

// Answered says that there is a response that was not refused.
func (x *Exchange) Answered() bool { return x.Response != nil && x.Response.Refusal == "" }

// Effective leaves out a refused message if the tester gave up after it, because it is no response. It also says why it was refused.
func (x *Exchange) Effective() (y *Exchange, refused string) {
	if x.Response == nil || x.Response.Refusal == "" || !x.Answers.Abandoned() {
		return x, ""
	}
	c := *x
	c.Response = nil
	return &c, x.Response.Refusal
}

// Settled says that nothing more is expected from the tester either. Answers from before the response may be incomplete.
func (x *Exchange) Settled() bool {
	return x.Finished() && x.Answers != nil && (x.Answers.StillTrying == nil || x.Answers.Abandoned())
}

// Settings of a run.
type Settings struct {
	Declarations Declarations
	Tolerance    time.Duration
	ErrorURL     string
}

// Wait is W: enough to tell two steps apart despite the tolerance.
func (s Settings) Wait() time.Duration { return 2*s.Tolerance + 10*time.Second }

// Outcome of an entry.
type Outcome string

// Outcomes. NotJudged is a state: there is no verdict yet.
const (
	Met           Outcome = "met"
	NotMet        Outcome = "not met"
	Departs       Outcome = "departs from a recommendation"
	NotApplicable Outcome = "not applicable"
	Manual        Outcome = "manual"
	Recorded      Outcome = "recorded"
	NotJudged     Outcome = "not judged"
)

// Verdict is the outcome of one entry in one scenario.
type Verdict struct {
	Entry    string  `json:"entry"`
	Scenario string  `json:"scenario"`
	Outcome  Outcome `json:"outcome"`
	Rule     string  `json:"rule,omitempty"`
	Reason   string  `json:"reason"`
	Unsigned bool    `json:"unsigned,omitempty"` // it rests on a message that nothing proves the IdP sent
}
