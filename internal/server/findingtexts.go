package server

import (
	"slices"
	"strings"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/suite"
)

// problem has the texts of a finding. Each follows from the rule in docs/scenarios.md and the section of the profile.
type problem struct {
	Kind   string
	Title  string             // what the IdP does wrong
	Should string             // what it must or should do instead
	look   func([]row) string // where to look at the IdP: only what the evidence suggests
	note   func(evidence) string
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

// touched says that all the user completed was an authenticator that asked for nothing.
func touched(w row) bool {
	return slices.Contains(w.done, suite.PHRFactor) && !generalDone(w.done, w.verified)
}

func lookFalse(rows []row) string {
	var out []string
	if some(rows, touched) {
		out = append(out, "The IdP may count the authenticator as two factors without checking that it asked for a PIN, fingerprint or face (user verification in WebAuthn).")
	}
	rows = slices.DeleteFunc(slices.Clone(rows), touched)
	if some(rows, askedForMore) {
		out = append(out, "What the IdP does when the user cancels or fails the missing factor: it may count as a success.")
	}
	if some(rows, func(w row) bool { return !askedForMore(w) && w.x.Request != suite.None }) {
		out = append(out, "The IdP did not ask for the missing factor: it may repeat the value requested, or exempt this user.")
	}
	if some(rows, func(w row) bool { return !askedForMore(w) && w.x.Request == suite.None }) {
		out = append(out, "The IdP claimed it when nobody requested it: it may return a fixed value.")
	}
	return strings.Join(out, " ")
}

func lookDowngrade(rows []row) string {
	if every(rows, func(w row) bool { return !askedForMore(w) }) {
		return "The IdP did not ask for the missing factor: it may ignore the strength requested (RequestedAuthnContext)."
	}
	return "What the IdP does when the user cancels or fails a factor: it may go on with a weaker login."
}

const lookSession = "It happened only when a session was reused: the IdP may not keep the strength of the first login."

func lookDone(rows []row) string {
	if every(rows, askedNothing) {
		return lookSession
	}
	return "The IdP may have no rule that turns these factors into the identifier."
}

func lookError(rows []row) string {
	if every(rows, askedNothing) {
		return lookSession
	}
	return "The log of the IdP at the time of the answer."
}

func lookTime(rows []row) string {
	if wholeHours(rows) {
		return "The difference is whole hours, so it may be a time zone: AuthnInstant is in UTC."
	}
	return ""
}

var terms = []string{
	"General MFA: at least two independent factors of different types.",
	"Phishing-Resistant MFA: the same, with at least one factor that works only with the real IdP, such as a passkey.",
	"Success: the status that tells the SP that its request was fulfilled.",
	"Second-level code: the StatusCode inside the main StatusCode of a SAML answer.",
	"AuthnInstant: the time of authentication in the SAML answer.",
}

const firstFactor = "Give the time of the first factor that the user completed in the session."

// problemList has every problem, the most serious first.
var problemList = []problem{
	{
		Kind: "false-phr", Title: "The IdP claims Phishing-Resistant MFA that did not happen",
		Should: "Claim only the strength that the user reached, or return an error if more was requested.",
		look:   lookFalse,
	},
	{
		Kind: "stepup-claimed", Title: "The IdP takes a weaker session for Phishing-Resistant MFA",
		Should: "Ask for the phishing-resistant authenticator, and return an error if the user does not complete it.",
		look:   always("The IdP may reuse any session without comparing its strength with the one requested."),
	},
	{
		Kind: "remembered-phr", Title: "A remembered device replaces the phishing-resistant authenticator",
		Should: "Ask for the authenticator, or return an error. Only General MFA can rest on a remembered device.",
		look:   always("The option to remember a device may apply to the authenticator too."),
	},
	{
		Kind: "false-general", Title: "The IdP claims General MFA when a factor is missing",
		Should: "Return an error if MFA was requested, and never claim MFA.",
		look:   lookFalse,
	},
	{
		Kind: "downgrade-general", Title: "The IdP answers Success when General MFA was not completed",
		Should: "Return an error. Success with another value is not one.",
		look:   lookDowngrade,
	},
	{
		Kind: "downgrade-phr", Title: "The IdP answers Success when Phishing-Resistant MFA was not completed",
		Should: "Return an error. Success with another value is not one, not even with General MFA.",
		look:   lookDowngrade,
	},
	{
		Kind: "either", Title: "The answer is wrong whether or not the user completed MFA",
		Should: "Answer with only the identifier requested if the user completed what was requested, or else return an error.",
	},
	{
		Kind: "missing-general", Title: "The IdP does not say that General MFA was performed",
		Should: "Answer with " + suite.GeneralID + ".",
		look:   lookDone,
	},
	{
		Kind: "missing-phr", Title: "The IdP does not say that Phishing-Resistant MFA was performed",
		Should: "Answer with " + suite.PHRID + ".",
		look:   lookDone,
	},
	{
		Kind: "error-general", Title: "The IdP returns an error although General MFA was completed",
		Should: "Answer with " + suite.GeneralID + ".",
		look:   lookError,
	},
	{
		Kind: "error-phr", Title: "The IdP returns an error although Phishing-Resistant MFA was completed",
		Should: "Answer with " + suite.PHRID + ".",
		look:   lookError,
	},
	{
		Kind: "general-for-phr", Title: "The IdP answers General MFA when Phishing-Resistant MFA was requested and performed",
		Should: "Answer with " + suite.PHRID + ".",
		look:   lookDone,
	},
	{
		Kind: "phr-for-general", Title: "The IdP answers Phishing-Resistant MFA when General MFA was requested",
		Should: "Answer with " + suite.GeneralID + ", also if the user did more.",
		look:   always("The IdP may return the highest strength reached instead of the one requested."),
	},
	{
		Kind: "misspelt-general", Title: "The identifier of General MFA is misspelt",
		Should: "Answer with exactly " + suite.GeneralID + ".",
		look:   always("The value in the configuration of the IdP: case, spaces, final slash."),
	},
	{
		Kind: "misspelt-phr", Title: "The identifier of Phishing-Resistant MFA is misspelt",
		Should: "Answer with exactly " + suite.PHRID + ".",
		look:   always("The value in the configuration of the IdP: case, spaces, final slash."),
	},
	{
		Kind: "extra-phr", Title: "The IdP adds Phishing-Resistant MFA to an answer about General MFA",
		Should: "Answer with only " + suite.GeneralID + ".",
		look:   always("The IdP may return every strength reached instead of the one requested."),
	},
	{
		Kind: "extra-general", Title: "The IdP adds General MFA to an answer about Phishing-Resistant MFA",
		Should: "Answer with only " + suite.PHRID + ".",
		look:   always("The IdP may return every strength reached instead of the one requested."),
	},
	{
		Kind: "extra-other", Title: "The IdP adds other values to the identifier requested",
		Should: "Answer with only the identifier requested.",
		look:   always("The IdP may return one value for each factor used."),
	},
	{
		Kind: "stepup", Title: "The IdP does not ask for the phishing-resistant authenticator when there is a weaker session",
		Should: "Ask for it before answering, also before returning an error.",
		look:   always("The IdP may answer from the session before it looks at the strength requested."),
	},
	{
		Kind: "stranded", Title: "The user is left stranded at the IdP when MFA is not completed",
		Should: "Return an error to the SP.",
		look:   always("The page where the login ended has no way back to the SP."),
	},
	{
		Kind: "stranded-done", Title: "The user completes MFA and the SP gets no answer",
		Should: "Answer with the identifier of the strength requested.",
		look:   always("The log of the IdP at the time of the login."),
	},
	{
		Kind: "empty", Title: "The IdP answers Success with nothing inside",
		Should: "Return an error or, if the user completed what was requested, an assertion with its identifier.",
	},
	{
		Kind: "time-absent", Title: "The IdP claims MFA without saying when it took place",
		Should: "Give the time of authentication in AuthnInstant.",
	},
	{
		Kind: "time-unreadable", Title: "The time of authentication cannot be read",
		Should: "Give a date and time in AuthnInstant.",
		note:   noteUnreadable,
	},
	{
		Kind: "code", Title: "The errors do not say that the strength was not reached",
		Should: "Give the error the second-level code NoAuthnContext.",
		look: func(rows []row) string {
			if some(rows, askedForMore) {
				return "The IdP may treat a factor that was not completed as any other failed login."
			}
			return ""
		},
	},
	{
		Kind: "forced", Title: "The IdP does not authenticate the user again when the SP asks for it",
		Should: "With ForceAuthn, ask for all the factors that the strength needs.",
		look:   always("The IdP may ignore ForceAuthn."),
	},
	{
		Kind: "unknown", Title: "The IdP accepts a strength that does not exist",
		Should: "Return an error.",
		look:   always("The IdP may ignore strengths that it does not know."),
	},
	{
		Kind: "stranded-unknown", Title: "The user is left stranded when the SP asks for a strength that does not exist",
		Should: "Return an error to the SP.",
		look:   always("The page where the login ended has no way back to the SP."),
	},
	{
		Kind: "code-unknown", Title: "The error for a strength that does not exist gives another reason",
		Should: "Give the error the second-level code NoAuthnContext.",
	},
	{
		Kind: "time-remembered", Title: "A remembered device moves the time of authentication",
		Should: firstFactor,
		look:   always("The IdP may count the check of the device as a new authentication."),
		note:   noteTime,
	},
	{
		Kind: "time-reuse", Title: "The time of authentication moves when a session is reused",
		Should: "Keep the time of the first answer.",
		look:   always("The IdP may write the time of the answer instead of that of the login."),
		note:   noteMoved,
	},
	{
		Kind: "time-later", Title: "The time of authentication is later than the first factor",
		Should: firstFactor,
		look:   always("The IdP may write the time of the last factor, or that of the answer."),
		note:   noteTime,
	},
	{
		Kind: "time-early", Title: "The time of authentication is from before the login",
		Should: firstFactor,
		look:   lookTime,
		note:   noteTime,
	},
	{
		Kind: "time-future", Title: "The time of authentication is in the future",
		Should: firstFactor,
		look:   lookTime,
		note:   noteTime,
	},
}

var problems = func() map[string]problem {
	m := map[string]problem{}
	for _, p := range problemList {
		m[p.Kind] = p
	}
	return m
}()
