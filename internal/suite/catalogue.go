// Package suite holds the catalogue entries, the scenarios and the rules that judge an answer. Every ID is that of
// docs/requirements.md or docs/scenarios.md; trace_test.go fails if they drift apart.
package suite

// Level is the effective level of an entry: it decides what a failure means.
type Level string

// Effective levels.
const (
	Must   Level = "MUST"
	Should Level = "SHOULD"
	Info   Level = "information"
)

// Entry is a catalogue entry that binds the IdP: in scope, or for a manual check.
type Entry struct {
	ID     string
	Level  Level
	Manual bool
	Text   string
	needs  func(Declarations) bool // nil: always applicable
}

// Declarations of the operator, D-1 to D-6.
type Declarations struct {
	General        bool `json:"D-1"`
	PHR            bool `json:"D-2"`
	RememberDevice bool `json:"D-3"`
	UserG          bool `json:"D-4"`
	UserP          bool `json:"D-5"`
	UserPGeneral   bool `json:"D-6"`
}

func general(d Declarations) bool    { return d.General }
func phr(d Declarations) bool        { return d.PHR }
func anyMFA(d Declarations) bool     { return d.General || d.PHR }
func remembered(d Declarations) bool { return anyMFA(d) && d.RememberDevice }

// Catalogue lists the entries in the order of docs/requirements.md.
var Catalogue = []Entry{
	{ID: "R-3.1-a", Level: Must, Manual: true, Text: "At least two distinct types of factors", needs: anyMFA},
	{ID: "R-3.2-a", Level: Info, Manual: true, Text: "Initial enrolment may rest on a single factor", needs: anyMFA},
	{ID: "R-3.2-b", Level: Must, Manual: true, Text: "The factors are independent", needs: anyMFA},
	{ID: "R-3.2-c", Level: Must, Manual: true, Text: "Independence when recovering, replacing or adding factors", needs: anyMFA},
	{ID: "R-3.2-d", Level: Must, Manual: true, Text: "The combination mitigates the compromise of any single factor", needs: anyMFA},
	{ID: "R-3.4-a", Level: Must, Manual: true, Text: "What qualifies as General MFA", needs: anyMFA},
	{ID: "R-3.5-a", Level: Must, Manual: true, Text: "Only the legitimate user, with the intended verifier, can authenticate", needs: phr},
	{ID: "R-3.5-b", Level: Must, Manual: true, Text: "No shared secrets or replayable outputs", needs: phr},
	{ID: "R-3.5-c", Level: Must, Manual: true, Text: "What qualifies as Phishing-Resistant MFA", needs: phr},
	{ID: "R-4.1-a", Level: Must, Text: "Identifier of General MFA", needs: anyMFA},
	{ID: "R-4.1-b", Level: Must, Manual: true, Text: "The General identifier is true", needs: anyMFA},
	{ID: "R-4.1-c", Level: Must, Text: "Identifier of Phishing-Resistant MFA", needs: phr},
	{ID: "R-4.1-d", Level: Must, Manual: true, Text: "The Phishing-Resistant identifier is true", needs: phr},
	{ID: "R-4.2.2.1-a", Level: Must, Text: "General requested and performed: assert General", needs: general},
	{ID: "R-4.2.2.1-b", Level: Must, Text: "General requested, Phishing-Resistant performed: assert General", needs: phr},
	{ID: "R-4.2.2.1-c", Level: Must, Text: "General requested, Phishing-Resistant performed: assert nothing else", needs: phr},
	{ID: "R-4.2.2.1-d", Level: Must, Text: "General requested, not performed: return an error"},
	{ID: "R-4.2.2.2-a", Level: Must, Text: "Phishing-Resistant requested and performed: assert it", needs: phr},
	{ID: "R-4.2.2.2-b", Level: Must, Text: "Phishing-Resistant requested, not performed: return an error"},
	{ID: "R-4.2.2.3-a", Level: Must, Text: "No identifier when a factor is bypassed or omitted"},
	{ID: "R-4.2.3.1-a", Level: Must, Text: "Step-up to Phishing-Resistant MFA over a weaker session", needs: phr},
	{ID: "R-4.2.3.2-a", Level: Info, Text: "An MFA session may be reused for General MFA", needs: anyMFA},
	{ID: "R-4.2.3.2-b", Level: Must, Text: "A reused session returns the General identifier", needs: anyMFA},
	{ID: "R-4.2.3.2-c", Level: Should, Text: "A reused session follows the rules on time", needs: anyMFA},
	{ID: "R-4.2.4-a", Level: Should, Text: "Time of the earliest interactive step of the session", needs: anyMFA},
	{ID: "R-4.2.4-b", Level: Should, Text: "Time not taken from a cookie that skips a challenge", needs: remembered},
	{ID: "R-4.2.4-c", Level: Should, Manual: true, Text: "Deployer keeps such features from influencing the time", needs: anyMFA},
	{ID: "R-4.2.4.1-a", Level: Must, Text: "Time of authentication present with an identifier", needs: anyMFA},
	{ID: "R-4.2.4.2-a", Level: Should, Text: "Time of the earliest required factor of the session", needs: anyMFA},
	{ID: "R-4.2.4.3-a", Level: Should, Manual: true, Text: "The factor behind the time needs interaction", needs: anyMFA},
	{ID: "R-4.2.4.4-a", Level: Should, Text: "Passive reuse does not advance the time", needs: anyMFA},
	{ID: "R-4.2.5-a", Level: Should, Text: "Forced authentication authenticates the user"},
	{ID: "R-4.2.5-b", Level: Should, Manual: true, Text: "Forced authentication uses all the required factors", needs: anyMFA},
	{ID: "R-4.2.5-c", Level: Should, Manual: true, Text: "Each factor of a forced authentication needs interaction", needs: anyMFA},
	{ID: "R-4.2.6-a", Level: Should, Text: "Error instead of leaving the user stranded"},
	{ID: "R-4.2.6-b", Level: Must, Text: "Errors follow the conventions of SAML"},
	{ID: "R-4.2.6-c", Level: Should, Text: "Errors say that the strength could not be satisfied"},
	{ID: "R-4.3-a", Level: Must, Text: "Results are expressed as Authentication Context", needs: anyMFA},
	{ID: "R-4.3-c", Level: Must, Text: "Assertions signal the strength with an identifier of the profile", needs: anyMFA},
	{ID: "R-4.3-e", Level: Must, Text: "Time signalled in AuthnInstant", needs: anyMFA},
	{ID: "R-4.3-f", Level: Should, Text: "Forced authentication signalled by ForceAuthn"},
	{ID: "R-4.3-g", Level: Info, Text: "errorURL in the metadata"},
	{ID: "R-4.3-h", Level: Must, Text: "NoAuthnContext on failure to satisfy the request"},
	{ID: "R-4.3-i", Level: Must, Text: "NoAuthnContext on failure to understand the request"},
}

// Applicable says whether e can be judged on an IdP with these declarations.
func (e Entry) Applicable(d Declarations) bool { return e.needs == nil || e.needs(d) }

func entry(id string) *Entry {
	for i := range Catalogue {
		if Catalogue[i].ID == id {
			return &Catalogue[i]
		}
	}
	return nil
}
