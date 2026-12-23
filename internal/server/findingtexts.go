package server

import (
	"slices"
	"strings"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/suite"
)

// problem has the texts of a finding. Each follows from the rule in docs/scenarios.md and the section of the profile.
type problem struct {
	Kind        string
	Title       string // what the IdP did wrong
	Lead        string // the same with a little more detail, or its effect
	Expects     string
	Sections    []string           // of the profile
	Consequence string             // for an SP
	look        func([]row) string // where to look at the IdP: only what the evidence suggests
	note        func(evidence) string
	Terms       []string
}

func always(s string) func([]row) string { return func([]row) string { return s } }

func some(rows []row, f func(row) bool) bool { return slices.ContainsFunc(rows, f) }

func every(rows []row, f func(row) bool) bool {
	return !some(rows, func(w row) bool { return !f(w) })
}

func askedNothing(w row) bool { return len(w.x.Answers.Asked) == 0 }

func askedForMore(w row) bool {
	if asked, sure := w.x.Answers.AskedBeyond(suite.SecondFactor, suite.PHRFactor); !asked && sure && w.x.Answers.Choice {
		return false
	}
	return slices.ContainsFunc(w.x.Answers.Asked, func(f suite.Factor) bool { return !slices.Contains(w.x.Answers.Completed, f) })
}

func lookFalse(rows []row) string {
	var out []string
	if some(rows, askedForMore) {
		out = append(out, "The IdP asked for the missing factor and then answered as if the user had completed it. The way out of that step (cancel, skip, failure) may end the login as a success.")
	}
	if some(rows, func(w row) bool { return !askedForMore(w) && w.x.Request != suite.None }) {
		out = append(out, "The IdP did not ask for the missing factor. It may return the value requested instead of the strength reached, or that user may be exempt.")
	}
	if some(rows, func(w row) bool { return !askedForMore(w) && w.x.Request == suite.None }) {
		out = append(out, "The IdP claimed it even when no strength was requested, so it may be returning a fixed value.")
	}
	if some(rows, func(w row) bool { return w.Scenario == "S-20" }) {
		out = append(out, "S-20 tests a second factor out of order or a user who is exempt: the IdP may be set to let the user in anyway (“fail open”).")
	}
	return strings.Join(out, " ")
}

func lookDowngrade(rows []row) string {
	if every(rows, func(w row) bool { return !askedForMore(w) }) {
		return "The IdP did not ask for the missing factor. It may be ignoring the strength in the request (RequestedAuthnContext)."
	}
	return "The IdP asked for a factor that the user did not complete, and went on. The way out of that step (cancel, skip, failure) may end the login with a lower strength."
}

func lookDone(rows []row) string {
	if every(rows, askedNothing) {
		return "It happened only when the IdP reused a session. It may not keep the strength reached in the first login, or not compare it with the new request."
	}
	return "The IdP may have no rule that turns these factors into the identifier."
}

func lookError(rows []row) string {
	if every(rows, askedNothing) {
		return "It happened only when the IdP reused a session. It may not keep the strength reached in the first login, or not compare it with the new request."
	}
	return "The log of the IdP at the time of the answer should have the cause of the error."
}

func lookTime(rows []row) string {
	if wholeHours(rows) {
		return "The difference is a whole number of hours, so it may come from a time zone: AuthnInstant is in UTC."
	}
	return ""
}

const (
	noError     = "If the strength requested is not reached, the IdP must return an error if it reasonably can. The suite reads that as whenever sending one is technically possible (decision A-9)."
	exactValue  = "An SP that asks for an exact match, as the profile recommends, may refuse the login even though the user did everything right."
	firstFactor = "The time of authentication should be that of the first factor the user completed in the session."
	staleTime   = "An SP that limits the age of a login takes this one for more recent than it is."
)

var (
	termGeneral = "General MFA: at least two independent factors of different types."
	termPHR     = "Phishing-Resistant MFA: the same, with at least one factor that works only with the real IdP, such as a passkey."
	termInstant = "AuthnInstant: the time of authentication in the SAML answer."
	termSecond  = "Second-level code: the StatusCode inside the main StatusCode of a SAML answer."
	termSuccess = "Success: the status that tells the SP that its request was fulfilled."
)

// problemList has every problem, the most serious first.
var problemList = []problem{
	{
		Kind: "false-phr", Title: "The IdP claims Phishing-Resistant MFA that did not happen",
		Lead:        "The answer carries the identifier of Phishing-Resistant MFA, but the user did not use a phishing-resistant authenticator.",
		Expects:     "An identifier must not be asserted when a factor it stands for is missing. " + noError,
		Sections:    []string{"4.2.2", "4.1"},
		Consequence: "An SP that trusts this value gives access to a user without the protection it asked for.",
		look:        lookFalse, Terms: []string{termPHR},
	},
	{
		Kind: "stepup-claimed", Title: "The IdP takes a weaker session for Phishing-Resistant MFA",
		Lead:        "The user had signed in with less. The IdP did not ask for the phishing-resistant authenticator, and answered that it had been used.",
		Expects:     "Over a session that is not Phishing-Resistant MFA, the IdP must ask for what is missing. If that is not completed, it must return an error.",
		Sections:    []string{"4.2.3.1", "4.2.2.2"},
		Consequence: "An SP that trusts this value gives access to a user without the protection it asked for.",
		look:        always("The IdP may be reusing any session without comparing its strength with the one requested."), Terms: []string{termPHR},
	},
	{
		Kind: "remembered-phr", Title: "A remembered device replaces the phishing-resistant authenticator",
		Lead:        "The IdP did not ask for the authenticator on a remembered device, and still claimed Phishing-Resistant MFA.",
		Expects:     "The phishing-resistant factor must not be left out. What remembers a device is a browser cookie, valid without any cryptographic proof, so it is no substitute (decision A-1).",
		Sections:    []string{"4.2.2.3", "4.2.2.2", "3.5"},
		Consequence: "An SP that trusts this value gives access to a user without the protection it asked for.",
		look:        always("The option to remember a device may apply to the phishing-resistant authenticator too. The suite accepts it for General MFA only."), Terms: []string{termPHR},
	},
	{
		Kind: "false-general", Title: "The IdP claims General MFA when a factor is missing",
		Lead:        "The answer carries the identifier of General MFA, but the user completed only part of it.",
		Expects:     "The identifier must not be asserted when a factor is skipped or missing. If the test asked for a strength that was not reached, the answer must be an error.",
		Sections:    []string{"4.2.2"},
		Consequence: "An SP that asks for MFA and trusts this value gives access to a user who did not complete it.",
		look:        lookFalse, Terms: []string{termGeneral},
	},
	{
		Kind: "downgrade-general", Title: "The IdP answers Success when General MFA was not completed",
		Lead:        "It should have returned an error. The answer does not claim General MFA, but it does not say that the request failed either.",
		Expects:     noError + " A success with another value is not that error.",
		Sections:    []string{"4.2.2.1"},
		Consequence: "An SP that does not check the value gives access without MFA. One that does check it cannot tell the user what went wrong.",
		look:        lookDowngrade, Terms: []string{termGeneral, termSuccess},
	},
	{
		Kind: "downgrade-phr", Title: "The IdP answers Success when Phishing-Resistant MFA was not completed",
		Lead:        "It should have returned an error. The answer does not claim Phishing-Resistant MFA, but it does not say that the request failed either.",
		Expects:     noError + " A success with another value, General MFA included, is not that error.",
		Sections:    []string{"4.2.2.2"},
		Consequence: "An SP that does not check the value gives access without the strength it asked for. One that does check it cannot tell the user what went wrong.",
		look:        lookDowngrade, Terms: []string{termPHR, termSuccess},
	},
	{
		Kind: "missing-general", Title: "The IdP does not say that General MFA was performed",
		Lead:        "The user completed the MFA requested, but the answer does not carry its identifier.",
		Expects:     "If General MFA is requested and performed, also with a phishing-resistant authenticator, the answer must carry " + suite.GeneralID + ".",
		Sections:    []string{"4.2.2.1"},
		Consequence: "An SP that requires MFA refuses a user who completed it.",
		look:        lookDone, Terms: []string{termGeneral},
	},
	{
		Kind: "missing-phr", Title: "The IdP does not say that Phishing-Resistant MFA was performed",
		Lead:        "The user completed the MFA requested, but the answer does not carry its identifier.",
		Expects:     "If Phishing-Resistant MFA is requested and performed, the answer must carry " + suite.PHRID + ".",
		Sections:    []string{"4.2.2.2"},
		Consequence: "An SP that requires Phishing-Resistant MFA refuses a user who completed it.",
		look:        lookDone, Terms: []string{termPHR},
	},
	{
		Kind: "error-general", Title: "The IdP returns an error although General MFA was completed",
		Lead:        "The user completed the MFA requested and could not get to the SP.",
		Expects:     "If General MFA is requested and performed, also with a phishing-resistant authenticator, the answer must carry " + suite.GeneralID + ".",
		Sections:    []string{"4.2.2.1"},
		Consequence: "The user cannot sign in to an SP that asks for General MFA.",
		look:        lookError, Terms: []string{termGeneral},
	},
	{
		Kind: "error-phr", Title: "The IdP returns an error although Phishing-Resistant MFA was completed",
		Lead:        "The user completed the MFA requested and could not get to the SP.",
		Expects:     "If Phishing-Resistant MFA is requested and performed, the answer must carry " + suite.PHRID + ".",
		Sections:    []string{"4.2.2.2"},
		Consequence: "The user cannot sign in to an SP that asks for Phishing-Resistant MFA.",
		look:        lookError, Terms: []string{termPHR},
	},
	{
		Kind: "general-for-phr", Title: "The IdP answers General MFA when Phishing-Resistant MFA was requested and performed",
		Lead:        "The user completed the stronger login, but the answer names only the weaker one.",
		Expects:     "If Phishing-Resistant MFA is requested and performed, the answer must carry " + suite.PHRID + ".",
		Sections:    []string{"4.2.2.2"},
		Consequence: "An SP that requires Phishing-Resistant MFA refuses a user who completed it.",
		look:        lookDone, Terms: []string{termGeneral, termPHR},
	},
	{
		Kind: "phr-for-general", Title: "The IdP answers Phishing-Resistant MFA when General MFA was requested",
		Lead:        "The user went beyond what was requested, and the answer names the stronger login instead of the one requested.",
		Expects:     "If General MFA is requested and Phishing-Resistant MFA is performed, the answer must carry only " + suite.GeneralID + ".",
		Sections:    []string{"4.2.2.1"},
		Consequence: exactValue,
		look:        always("The IdP may be returning the highest strength reached instead of the one requested."), Terms: []string{termGeneral, termPHR},
	},
	{
		Kind: "misspelt-general", Title: "The identifier of General MFA is misspelt",
		Lead:        "The value is almost the identifier, but differs in case, spaces or a final slash.",
		Expects:     "The value must be exactly " + suite.GeneralID + ".",
		Sections:    []string{"4.1", "4.3"},
		Consequence: "An SP that compares the value as it is does not recognise it as General MFA.",
		look:        always("The value written in the configuration of the IdP."),
	},
	{
		Kind: "misspelt-phr", Title: "The identifier of Phishing-Resistant MFA is misspelt",
		Lead:        "The value is almost the identifier, but differs in case, spaces or a final slash.",
		Expects:     "The value must be exactly " + suite.PHRID + ".",
		Sections:    []string{"4.1", "4.3"},
		Consequence: "An SP that compares the value as it is does not recognise it as Phishing-Resistant MFA.",
		look:        always("The value written in the configuration of the IdP."),
	},
	{
		Kind: "extra-phr", Title: "The IdP adds Phishing-Resistant MFA to an answer about General MFA",
		Lead:     "The answer carries the identifier requested, and also the other one.",
		Expects:  "If General MFA is requested and Phishing-Resistant MFA is performed, the answer must carry only " + suite.GeneralID + ".",
		Sections: []string{"4.2.2.1"},
		look:     always("The IdP may be returning every strength reached instead of the one requested."), Terms: []string{termGeneral, termPHR},
	},
	{
		Kind: "extra-general", Title: "The IdP adds General MFA to an answer about Phishing-Resistant MFA",
		Lead:     "The answer carries the identifier requested, and also the other one.",
		Expects:  "The answer must carry the identifier requested and no other value. The profile says so for General MFA; the suite applies it to both (decision A-15).",
		Sections: []string{"4.2.2"},
		look:     always("The IdP may be returning every strength reached instead of the one requested."), Terms: []string{termGeneral, termPHR},
	},
	{
		Kind: "extra-other", Title: "The IdP adds other values to the identifier requested",
		Lead:     "The answer carries the identifier requested, and also a value that nobody asked for.",
		Expects:  "The answer must carry the identifier requested and no other value. The profile says so when Phishing-Resistant MFA is performed for a request of General MFA; the suite applies it to every answer (decision A-15).",
		Sections: []string{"4.2.2"},
		look:     always("The IdP may be returning one value for each factor or method used, instead of the one requested."),
	},
	{
		Kind: "stepup", Title: "The IdP does not ask for the phishing-resistant authenticator when there is a weaker session",
		Lead:        "The user has the authenticator and had signed in with less. The IdP answered without asking for it.",
		Expects:     "Over a session that is not Phishing-Resistant MFA, the IdP must ask for what is missing before it answers. An error without asking is a breach too, because the user has an authenticator (decision A-7).",
		Sections:    []string{"4.2.3.1"},
		Consequence: "A user who is already signed in may not be able to reach the strength that the SP asks for.",
		look:        always("The IdP may be answering from the session before it looks at the strength requested."), Terms: []string{termPHR},
	},
	{
		Kind: "stranded", Title: "The user is left stranded at the IdP when MFA is not completed",
		Lead:        "The IdP offered no way forward or back, and the SP got no answer.",
		Expects:     noError,
		Sections:    []string{"4.2.2", "4.2.6"},
		Consequence: "The SP never knows that the login failed, so it can neither help the user nor offer another way.",
		look:        always("The page where the login ended has no way back to the SP."),
	},
	{
		Kind: "stranded-done", Title: "The user completes MFA and the SP gets no answer",
		Lead:        "The user did what the IdP asked for and was left there with no way forward or back.",
		Expects:     "If the strength requested is performed, the IdP must answer with its identifier.",
		Sections:    []string{"4.2.2"},
		Consequence: "The user cannot sign in to an SP that asks for this strength.",
		look:        always("The log of the IdP at the time of the login should have the cause."),
	},
	{
		Kind: "empty", Title: "The IdP answers Success with nothing inside",
		Lead:        "The status says that the login went well, but there is no assertion about the user.",
		Expects:     "An answer without an assertion must have an error as its status. If the strength requested was performed, the answer must carry its identifier instead.",
		Sections:    []string{"4.2.6", "4.2.2"},
		Consequence: "The SP has no user to let in, and no error to show.",
	},
	{
		Kind: "time-absent", Title: "The IdP claims MFA without saying when it took place",
		Lead:        "The answer has no AuthnInstant.",
		Expects:     "An answer that claims General or Phishing-Resistant MFA must carry the time of authentication. SAML requires it as well.",
		Sections:    []string{"4.2.4.1", "4.3"},
		Consequence: "An SP cannot know how recent the login is, and its software may refuse the answer as invalid SAML.",
		Terms:       []string{termInstant},
	},
	{
		Kind: "time-unreadable", Title: "The time of authentication cannot be read",
		Lead:        "AuthnInstant has a value that is not a date and time.",
		Expects:     "An answer that claims General or Phishing-Resistant MFA must carry the time of authentication.",
		Sections:    []string{"4.2.4.1", "4.3"},
		Consequence: "An SP cannot know how recent the login is, and its software may refuse the answer as invalid SAML.",
		note:        noteUnreadable, Terms: []string{termInstant},
	},
	{
		Kind: "code", Title: "The errors do not say that the strength was not reached",
		Lead:        "The IdP returned an error, as it should, but without the code NoAuthnContext.",
		Expects:     "The second-level code of the error must be NoAuthnContext when the IdP cannot satisfy, or does not understand, a request for General or Phishing-Resistant MFA.",
		Sections:    []string{"4.3", "4.2.6"},
		Consequence: "An SP cannot tell this error from any other, so it cannot explain to the user that MFA is missing.",
		look: func(rows []row) string {
			if some(rows, askedForMore) {
				return "The user did not complete a factor. The IdP may treat that as any failed or cancelled login, with its own code."
			}
			return ""
		},
		Terms: []string{termSecond},
	},
	{
		Kind: "forced", Title: "The IdP does not authenticate the user again when the SP asks for it",
		Lead:        "The request had ForceAuthn, and the IdP answered from the session without asking for anything.",
		Expects:     "With ForceAuthn, the IdP should authenticate the user at once, with all the factors that the strength needs.",
		Sections:    []string{"4.2.5", "4.3"},
		Consequence: "An SP that wants to check again who is there, for example before a sensitive operation, does not get that check.",
		look:        always("The IdP may be ignoring ForceAuthn."),
	},
	{
		Kind: "unknown", Title: "The IdP accepts a strength that does not exist",
		Lead:        "The test asked for a value that no IdP supports, and the answer is Success.",
		Expects:     "If the IdP cannot satisfy the strength requested, it should return an error.",
		Sections:    []string{"4.2.6"},
		Consequence: "An SP that does not check the value takes its request as fulfilled.",
		look:        always("The IdP may be ignoring strengths that it does not know."), Terms: []string{termSuccess},
	},
	{
		Kind: "stranded-unknown", Title: "The user is left stranded when the SP asks for a strength that does not exist",
		Lead:        "The IdP offered no way forward or back, and the SP got no answer.",
		Expects:     "If the IdP cannot satisfy the strength requested, it should return an error instead of leaving the user stranded.",
		Sections:    []string{"4.2.6"},
		Consequence: "The SP never knows that the login failed.",
		look:        always("The page where the login ended has no way back to the SP."),
	},
	{
		Kind: "code-unknown", Title: "The error for a strength that does not exist gives another reason",
		Lead:     "The IdP returned an error, as it should, but without the code NoAuthnContext.",
		Expects:  "An error should say clearly that the strength requested could not be satisfied. In SAML, the second-level code NoAuthnContext says so.",
		Sections: []string{"4.2.6"},
		Terms:    []string{termSecond},
	},
	{
		Kind: "time-remembered", Title: "A remembered device moves the time of authentication",
		Lead:        "The IdP asked for nothing, and AuthnInstant is the time of that request instead of the time of the password.",
		Expects:     "The time should be that of the first step the user completed in the session. The cookie of a remembered device should not set it.",
		Sections:    []string{"4.2.4"},
		Consequence: staleTime,
		look:        always("The IdP may count the check of the device as a new authentication."),
		note:        noteTime, Terms: []string{termInstant},
	},
	{
		Kind: "time-reuse", Title: "The time of authentication moves when a session is reused",
		Lead:        "The IdP answered from the session without asking for anything, but with a later time than in the first answer.",
		Expects:     "The time of authentication should stay the same when the session is reused without any interaction.",
		Sections:    []string{"4.2.4"},
		Consequence: staleTime,
		look:        always("The IdP may be writing the time of the answer instead of the time of the login."),
		note:        noteMoved, Terms: []string{termInstant},
	},
	{
		Kind: "time-later", Title: "The time of authentication is later than the first factor",
		Lead:        "The user completed the first factor, and some time later the second. AuthnInstant is not the time of the first.",
		Expects:     firstFactor,
		Sections:    []string{"4.2.4"},
		Consequence: staleTime,
		look:        always("The IdP may be writing the time of the last factor, or that of the answer."),
		note:        noteLater, Terms: []string{termInstant},
	},
	{
		Kind: "time-early", Title: "The time of authentication is from before the login",
		Lead:        "AuthnInstant is earlier than the first step of the user, and the clocks of the IdP and the suite agree.",
		Expects:     firstFactor,
		Sections:    []string{"4.2.4"},
		Consequence: "An SP that limits the age of a login takes this one for older than it is, and may refuse it.",
		look:        lookTime, note: noteTime, Terms: []string{termInstant},
	},
	{
		Kind: "time-future", Title: "The time of authentication is in the future",
		Lead:        "AuthnInstant is later than the answer that carries it, and the clocks of the IdP and the suite agree.",
		Expects:     firstFactor,
		Sections:    []string{"4.2.4"},
		Consequence: "An SP cannot know how recent the login is.",
		look:        lookTime, note: noteTime, Terms: []string{termInstant},
	},
}

var problems = func() map[string]problem {
	m := map[string]problem{}
	for _, p := range problemList {
		m[p.Kind] = p
	}
	return m
}()
