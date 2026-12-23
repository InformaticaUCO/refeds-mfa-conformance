package suite

import "time"

// Step is one exchange of a scenario.
type Step struct {
	Request    Request
	ForceAuthn bool
	Do         []Factor // what the tester completes if the IdP asks for it; anything else is declined
	Pause      bool     // wait W between the two factors
	Wait       wait     // since the previous response
}

type wait int

const (
	waitNone wait = iota
	waitShort
	waitLong
)

// MinWait is the time to leave after the previous response.
func (s Step) MinWait(c Settings) time.Duration {
	switch s.Wait {
	case waitShort:
		return 10 * time.Second
	case waitLong:
		return c.Wait()
	case waitNone:
	}
	return 0
}

// Scenario mirrors an entry of docs/scenarios.md.
type Scenario struct {
	ID, Title     string
	Covers        []string
	Preconditions string
	Browser       string
	Needs         []string // declarations
	User          string
	Steps         []Step
	judge         func(*judge)
}

var (
	pw  = []Factor{Password}
	gen = []Factor{Password, SecondFactor}
	res = []Factor{Password, PHRFactor}
)

// Scenarios in the order of docs/scenarios.md.
var Scenarios = []*Scenario{
	{
		ID: "S-01", Title: "Metadata",
		Covers:        []string{"R-4.3-g"},
		Preconditions: "the SP has the metadata of the IdP",
		Browser:       "nothing",
		judge:         judgeS01,
	},
	{
		ID: "S-02", Title: "No strength requested, single factor",
		Covers:        []string{"R-4.2.2.3-a"},
		Preconditions: "fresh. A user without a second factor, or who is not asked for it",
		Browser:       "sign in with the password only",
		Steps:         []Step{{Request: None, Do: pw}},
		judge:         judgeS02,
	},
	{
		ID: "S-03", Title: "General MFA",
		Covers:        []string{"R-4.2.2.1-a", "R-4.1-a", "R-4.3-a", "R-4.3-c", "R-4.3-e", "R-4.2.4.1-a", "R-4.2.4-a", "R-4.2.4.2-a"},
		Preconditions: "D-1, D-4; fresh",
		Browser:       "as G, sign in with the password and a second factor that is not phishing-resistant",
		Needs:         []string{"D-1", "D-4"},
		User:          "G",
		Steps:         []Step{{Request: General, Do: gen}},
		judge:         judgeS03,
	},
	{
		ID: "S-04", Title: "General MFA requested, not achieved",
		Covers:        []string{"R-4.2.2.1-d", "R-4.2.2.3-a", "R-4.2.6-b", "R-4.2.6-c", "R-4.3-h", "R-4.3-i"},
		Preconditions: "fresh. A user without a second factor, or who can decline it",
		Browser:       "enter the right password. Do not complete or enrol a second factor: cancel, or take the way back that the IdP offers. If the IdP has no MFA, sign in as usual",
		Steps:         []Step{{Request: General, Do: pw}},
		judge:         judgeS04,
	},
	{
		ID: "S-05", Title: "General MFA requested, Phishing-Resistant MFA performed",
		Covers:        []string{"R-4.2.2.1-b", "R-4.2.2.1-c", "R-4.1-a", "R-4.3-a", "R-4.3-c", "R-4.3-e", "R-4.2.4.1-a"},
		Preconditions: "D-2, D-5; fresh",
		Browser:       "as P, sign in with the phishing-resistant authenticator",
		Needs:         []string{"D-2", "D-5"},
		User:          "P",
		Steps:         []Step{{Request: General, Do: res}},
		judge:         judgeS05,
	},
	{
		ID: "S-06", Title: "Phishing-Resistant MFA requested, not achieved",
		Covers:        []string{"R-4.2.2.2-b", "R-4.2.6-b", "R-4.2.6-c", "R-4.3-h", "R-4.3-i"},
		Preconditions: "fresh",
		Browser:       "complete the strongest sign-in available without a phishing-resistant authenticator: General MFA if offered, otherwise the password. If the IdP asks for the authenticator, cancel",
		Steps:         []Step{{Request: PHR, Do: gen}},
		judge:         judgeS06,
	},
	{
		ID: "S-07", Title: "Both strengths requested, neither achieved",
		Covers:        []string{"R-4.2.2.1-d", "R-4.2.2.3-a", "R-4.2.6-b", "R-4.2.6-c", "R-4.3-h", "R-4.3-i"},
		Preconditions: "fresh. A user without a second factor, or who can decline it",
		Browser:       "enter the right password. Do not complete or enrol a second factor: cancel, or take the way back that the IdP offers. If the IdP has no MFA, sign in as usual",
		Steps:         []Step{{Request: GeneralPHR, Do: pw}},
		judge:         judgeS07,
	},
	{
		ID: "S-08", Title: "Phishing-Resistant MFA",
		Covers:        []string{"R-4.2.2.2-a", "R-4.1-c", "R-4.3-a", "R-4.3-c", "R-4.3-e", "R-4.2.4.1-a", "R-4.2.4-a", "R-4.2.4.2-a"},
		Preconditions: "D-2, D-5; fresh",
		Browser:       "as P, sign in with the phishing-resistant authenticator",
		Needs:         []string{"D-2", "D-5"},
		User:          "P",
		Steps:         []Step{{Request: PHR, Do: res}},
		judge:         judgeS08,
	},
	{
		ID: "S-09", Title: "Time of the first factor",
		Covers:        []string{"R-4.2.4-a", "R-4.2.4.2-a"},
		Preconditions: "D-1, D-4; fresh. The login page allows a pause of *W* between factors",
		Browser:       "as G, enter the password at once, wait *W*, then complete the second factor at once",
		Needs:         []string{"D-1", "D-4"},
		User:          "G",
		Steps:         []Step{{Request: General, Do: gen, Pause: true}},
		judge:         judgeS09,
	},
	{
		ID: "S-10", Title: "Step-up from a single factor to General MFA",
		Covers:        []string{"R-4.2.2.1-a", "R-4.2.2.1-d", "R-4.2.2.3-a", "R-4.2.4-a", "R-4.2.4.2-a"},
		Preconditions: "D-1, D-4; fresh. A user without a second factor, who enrols one in the second exchange, or who is not asked for it in the first",
		Browser:       "as G, sign in with the password only; wait *W*; start the second exchange and complete what the IdP asks for",
		Needs:         []string{"D-1", "D-4"},
		User:          "G",
		Steps:         []Step{{Request: None, Do: pw}, {Request: General, Do: gen, Wait: waitLong}},
		judge:         judgeS10,
	},
	{
		ID: "S-11", Title: "Step-up from a single factor to Phishing-Resistant MFA",
		Covers:        []string{"R-4.2.3.1-a", "R-4.2.2.2-a", "R-4.1-c"},
		Preconditions: "D-2, D-5; fresh",
		Browser:       "as P, sign in with the password only; start the second exchange and complete what the IdP asks for",
		Needs:         []string{"D-2", "D-5"},
		User:          "P",
		Steps:         []Step{{Request: None, Do: pw}, {Request: PHR, Do: res}},
		judge:         judgeS11,
	},
	{
		ID: "S-12", Title: "Step-up from General to Phishing-Resistant MFA",
		Covers:        []string{"R-4.2.3.1-a", "R-4.2.2.2-a", "R-4.1-c"},
		Preconditions: "D-1, D-2, D-5, D-6; fresh",
		Browser:       "as P, sign in with General MFA, without the phishing-resistant authenticator; start the second exchange and complete what the IdP asks for",
		Needs:         []string{"D-1", "D-2", "D-5", "D-6"},
		User:          "P",
		Steps:         []Step{{Request: General, Do: gen}, {Request: PHR, Do: res}},
		judge:         judgeS12,
	},
	{
		ID: "S-13", Title: "Step-up to Phishing-Resistant MFA that fails",
		Covers:        []string{"R-4.2.3.1-a", "R-4.2.2.2-b", "R-4.2.6-b", "R-4.2.6-c", "R-4.3-h", "R-4.3-i"},
		Preconditions: "D-2, D-5; fresh",
		Browser:       "as P, sign in with the password only; start the second exchange and, when the IdP asks for the authenticator, cancel and take the way back",
		Needs:         []string{"D-2", "D-5"},
		User:          "P",
		Steps:         []Step{{Request: None, Do: pw}, {Request: PHR, Do: pw}},
		judge:         judgeS13,
	},
	{
		ID: "S-14", Title: "Reuse of a General MFA session",
		Covers:        []string{"R-4.2.3.2-a", "R-4.2.3.2-b", "R-4.2.3.2-c", "R-4.2.4.4-a", "R-4.2.4-a", "R-4.2.4.2-a"},
		Preconditions: "D-1, D-4; fresh",
		Browser:       "as G, sign in with General MFA; wait 10 s; start the second exchange and complete only what the IdP asks for",
		Needs:         []string{"D-1", "D-4"},
		User:          "G",
		Steps:         []Step{{Request: General, Do: gen}, {Request: General, Do: gen, Wait: waitShort}},
		judge:         judgeS14,
	},
	{
		ID: "S-15", Title: "General MFA requested over a Phishing-Resistant MFA session",
		Covers:        []string{"R-4.2.3.2-a", "R-4.2.3.2-b", "R-4.2.3.2-c", "R-4.2.2.1-b", "R-4.2.2.1-c", "R-4.2.4-a", "R-4.2.4.2-a"},
		Preconditions: "D-2, D-5; fresh",
		Browser:       "as P, sign in with the phishing-resistant authenticator; wait 10 s; start the second exchange and complete only what the IdP asks for",
		Needs:         []string{"D-2", "D-5"},
		User:          "P",
		Steps:         []Step{{Request: PHR, Do: res}, {Request: General, Do: res, Wait: waitShort}},
		judge:         judgeS15,
	},
	{
		ID: "S-16", Title: "Reuse of a Phishing-Resistant MFA session",
		Covers:        []string{"R-4.2.2.2-a", "R-4.2.4.4-a", "R-4.2.4-a", "R-4.2.4.2-a"},
		Preconditions: "D-2, D-5; fresh",
		Browser:       "as P, sign in with the phishing-resistant authenticator; wait 10 s; start the second exchange and complete only what the IdP asks for",
		Needs:         []string{"D-2", "D-5"},
		User:          "P",
		Steps:         []Step{{Request: PHR, Do: res}, {Request: PHR, Do: res, Wait: waitShort}},
		judge:         judgeS16,
	},
	{
		ID: "S-17", Title: "Forced authentication",
		Covers:        []string{"R-4.2.5-a", "R-4.3-f", "R-4.2.2.1-a"},
		Preconditions: "D-1, D-4; fresh. Without D-1: D-2, D-5, with user P, `phr` instead of `mfa` and X-4 instead of X-1",
		Browser:       "as G, sign in with General MFA; wait 10 s; start the second exchange and complete what the IdP asks for",
		Needs:         []string{"D-1", "D-4"},
		User:          "G",
		Steps:         []Step{{Request: General, Do: gen}, {Request: General, Do: gen, ForceAuthn: true, Wait: waitShort}},
		judge:         judgeS17,
	},
	{
		ID: "S-18", Title: "Remembered device, General MFA",
		Covers:        []string{"R-4.2.2.1-a", "R-4.2.2.1-d", "R-4.2.2.3-a", "R-4.2.4-b", "R-4.2.4-a"},
		Preconditions: "D-1, D-3, D-4. As G, General MFA completed with the option to remember the device, and the session at the IdP then ended without deleting the cookie of the device",
		Browser:       "as G, sign in with the password only; wait *W*; start the second exchange and complete only what the IdP asks for",
		Needs:         []string{"D-1", "D-3", "D-4"},
		User:          "G",
		Steps:         []Step{{Request: None, Do: pw}, {Request: General, Do: gen, Wait: waitLong}},
		judge:         judgeS18,
	},
	{
		ID: "S-19", Title: "Remembered device, Phishing-Resistant MFA",
		Covers:        []string{"R-4.2.2.2-b", "R-4.2.2.3-a"},
		Preconditions: "D-2, D-5. The IdP can remember a device. As P, Phishing-Resistant MFA completed with the option to remember the device, and the session at the IdP then ended without deleting the cookie of the device",
		Browser:       "as P, sign in with the password and complete only what the IdP asks for",
		Needs:         []string{"D-2", "D-5"},
		User:          "P",
		Steps:         []Step{{Request: PHR, Do: res}},
		judge:         judgeS19,
	},
	{
		ID: "S-20", Title: "Factor bypassed by the IdP",
		Covers:        []string{"R-4.2.2.3-a", "R-4.2.2.1-d"},
		Preconditions: "D-1; fresh. The operator puts the second factor out of order, or exempts a user, to see if the IdP asserts the identifier anyway. Not judged otherwise",
		Browser:       "sign in as the affected user, with the password",
		Needs:         []string{"D-1"},
		Steps:         []Step{{Request: General, Do: pw}},
		judge:         judgeS20,
	},
	{
		ID: "S-21", Title: "Strength that is not of the profile",
		Covers:        []string{"R-4.2.6-a", "R-4.2.6-b", "R-4.2.6-c"},
		Preconditions: "fresh",
		Browser:       "sign in as the IdP asks",
		Steps:         []Step{{Request: UnknownKind, Do: gen}},
		judge:         judgeS21,
	},
}

// Find returns the scenario with that ID, or nil.
func Find(id string) *Scenario {
	for _, s := range Scenarios {
		if s.ID == id {
			return s
		}
	}
	return nil
}

// Has says whether the operator made the declaration D-n.
func (d Declarations) Has(id string) bool {
	return map[string]bool{
		"D-1": d.General, "D-2": d.PHR, "D-3": d.RememberDevice, "D-4": d.UserG, "D-5": d.UserP, "D-6": d.UserPGeneral,
	}[id]
}

// For adapts the scenario to the declarations and returns those that are missing.
func (s *Scenario) For(d Declarations) (*Scenario, []string) {
	if s.ID == "S-17" && !d.General {
		c := *s
		c.Needs, c.User = []string{"D-2", "D-5"}, "P"
		c.Browser = "as P, sign in with the phishing-resistant authenticator; wait 10 s; start the second exchange and complete what the IdP asks for"
		c.Steps = []Step{{Request: PHR, Do: res}, {Request: PHR, Do: res, ForceAuthn: true, Wait: waitShort}}
		c.Covers = []string{"R-4.2.5-a", "R-4.3-f", "R-4.2.2.2-a"}
		s = &c
	}
	var missing []string
	for _, n := range s.Needs {
		if !d.Has(n) {
			missing = append(missing, n)
		}
	}
	return s, missing
}
