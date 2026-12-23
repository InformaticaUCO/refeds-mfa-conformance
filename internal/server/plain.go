package server

import (
	"regexp"
	"slices"
	"strings"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/suite"
)

// requirementText says a requirement in plain words, and when it can be judged.
type requirementText struct{ Says, When string }

var requirementTexts = map[string]requirementText{
	"R-4.1-a":     {"The answer names General MFA with its exact identifier", "the answer claims General MFA"},
	"R-4.1-c":     {"The answer names Phishing-Resistant MFA with its exact identifier", "the answer claims Phishing-Resistant MFA"},
	"R-4.2.2.1-a": {"General MFA requested and performed: the answer says General MFA", "the user completes the General MFA requested"},
	"R-4.2.2.1-b": {"General MFA requested, Phishing-Resistant MFA performed: the answer says General MFA", "General MFA is requested and the user completes Phishing-Resistant MFA"},
	"R-4.2.2.1-c": {"General MFA requested, Phishing-Resistant MFA performed: the answer says nothing else", "General MFA is requested, the user completes Phishing-Resistant MFA and the answer says General MFA"},
	"R-4.2.2.1-d": {"General MFA requested and not performed: the answer is an error", "General MFA is requested and the user does not complete it"},
	"R-4.2.2.2-a": {"Phishing-Resistant MFA requested and performed: the answer says so", "the user completes the Phishing-Resistant MFA requested"},
	"R-4.2.2.2-b": {"Phishing-Resistant MFA requested and not performed: the answer is an error", "Phishing-Resistant MFA is requested and the user does not complete it"},
	"R-4.2.2.3-a": {"The answer claims no MFA when a factor is skipped or missing", "a login ends with a factor missing"},
	"R-4.2.3.1-a": {"Phishing-Resistant MFA requested over a weaker session: the IdP asks for what is missing", "Phishing-Resistant MFA is requested in a session with less"},
	"R-4.2.3.2-a": {"A session with MFA may be reused to answer a request of General MFA", "General MFA is requested in a session with MFA"},
	"R-4.2.3.2-b": {"The answer from a reused session says General MFA", "the IdP reuses a session with MFA to answer a request of General MFA"},
	"R-4.2.3.2-c": {"The answer from a reused session follows the rules on the time of authentication", "the IdP reuses a session with MFA, and both answers carry a valid time"},
	"R-4.2.4-a":   {"The time of authentication is that of the first step the user completed in the session", "an answer claims MFA with a valid time, and the clocks of the IdP and the suite agree"},
	"R-4.2.4-b":   {"The cookie of a remembered device does not set the time of authentication", "the IdP answers on a remembered device without asking for anything, and claims General MFA with a valid time"},
	"R-4.2.4.1-a": {"An answer that claims MFA carries the time of authentication", "an answer claims MFA"},
	"R-4.2.4.2-a": {"The time of authentication is that of the first factor completed in the session", "an answer claims MFA with a valid time, and the clocks of the IdP and the suite agree"},
	"R-4.2.4.4-a": {"Reusing a session without any interaction does not move the time of authentication", "the IdP reuses a session to answer the same request, and both answers carry a valid time"},
	"R-4.2.5-a":   {"When the SP forces authentication, the IdP authenticates the user again", "the SP forces authentication in a session with MFA"},
	"R-4.2.6-a":   {"If the strength cannot be satisfied, the IdP returns an error instead of leaving the user stranded", "a strength that does not exist is requested"},
	"R-4.2.6-b":   {"Errors follow the conventions of SAML: their status is not Success", "the IdP answers without an assertion"},
	"R-4.2.6-c":   {"Errors say that the strength could not be satisfied", "the IdP returns an error because the strength was not reached"},
	"R-4.3-a":     {"The strength reached is given as a SAML Authentication Context", "an answer claims MFA"},
	"R-4.3-c":     {"The strength reached is given with an identifier of the profile", "an answer claims MFA"},
	"R-4.3-e":     {"The time of authentication is in AuthnInstant", "an answer claims MFA"},
	"R-4.3-f":     {"The IdP acts on ForceAuthn, the way an SP forces authentication", "the SP forces authentication in a session with MFA"},
	"R-4.3-g":     {"The metadata of the IdP has an errorURL, where an SP can send a user after an error", "the suite has the metadata of the IdP"},
	"R-4.3-h":     {"The error for a strength that was not reached has the code NoAuthnContext", "the IdP returns an error to a request of MFA that was not completed"},
	"R-4.3-i":     {"The error for a request that the IdP does not understand has the code NoAuthnContext", "the IdP returns an error to a request of MFA that was not completed"},
}

var scenarioTexts = map[string]string{
	"S-01": "Does the metadata of the IdP say where to send a user after an error?",
	"S-02": "The user signs in with a password and nobody asks for MFA. Does the IdP avoid claiming it?",
	"S-03": "General MFA is requested and the user completes it. Does the answer say so, with the right time?",
	"S-04": "General MFA is requested and the user completes only the password. Does the IdP return an error?",
	"S-05": "General MFA is requested and the user completes Phishing-Resistant MFA. Does the answer say General MFA, and only that?",
	"S-06": "Phishing-Resistant MFA is requested and the user completes something weaker. Does the IdP return an error?",
	"S-07": "Either strength would do and the user completes only the password. Does the IdP return an error?",
	"S-08": "Phishing-Resistant MFA is requested and the user completes it. Does the answer say so, with the right time?",
	"S-09": "The user waits between the two factors. Is the time of authentication that of the first one?",
	"S-10": "The user signs in with a password, and later the SP requests General MFA. Does the IdP get what is missing, or return an error?",
	"S-11": "The user signs in with a password, and later the SP requests Phishing-Resistant MFA. Does the IdP ask for the authenticator?",
	"S-12": "The user signs in with General MFA, and later the SP requests Phishing-Resistant MFA. Does the IdP ask for the authenticator?",
	"S-13": "As in S-11, but the user cancels when the IdP asks for the authenticator. Does the IdP return an error?",
	"S-14": "General MFA is requested twice in the same session. If the IdP does not ask again, does it keep the time of the first login?",
	"S-15": "General MFA is requested in a session with Phishing-Resistant MFA. Does the answer say General MFA, with the time of the first login?",
	"S-16": "Phishing-Resistant MFA is requested twice in the same session. If the IdP does not ask again, does it keep the time of the first login?",
	"S-17": "The SP forces a new authentication in a session with MFA. Does the IdP authenticate the user again?",
	"S-18": "General MFA is requested on a remembered device. What does the IdP claim, and with what time?",
	"S-19": "Phishing-Resistant MFA is requested on a remembered device. Does the IdP avoid claiming it without the authenticator?",
	"S-20": "The operator puts the second factor out of order, or exempts a user. Does the IdP avoid claiming General MFA?",
	"S-21": "The SP requests a strength that does not exist. Does the IdP return an error?",
}

// reasonTexts are the reasons of the judge for what is not a failure. A failure is explained by its finding.
var reasonTexts = map[string]string{
	"exact identifier":                                   "The identifier is exact.",
	"AuthnInstant present":                               "The answer carries a valid time of authentication.",
	"the top-level status is an error":                   "The answer had no assertion, and its status is an error.",
	"NoAuthnContext; the SP cannot tell the cause":       "The error has the code NoAuthnContext.",
	"NoAuthnContext":                                     "The error has the code NoAuthnContext.",
	"General asserted":                                   "The answer says General MFA.",
	"nothing else asserted":                              "The answer says nothing else.",
	"the requested identifier alone":                     "The answer carries the identifier requested and nothing else.",
	"error returned":                                     "The IdP returned an error, as it had to.",
	"AuthnInstant belongs to the exchange":               "The time is within the login.",
	"no identifier asserted":                             "The answer claims no MFA.",
	"AuthnInstant is the time of the first factor":       "The time is that of the first factor.",
	"AuthnInstant is the time of the password":           "The time is that of the password, the first factor of the session.",
	"the phishing-resistant authenticator was asked for": "The IdP asked for the phishing-resistant authenticator.",
	"AuthnInstant did not advance":                       "The time did not move.",
	"the General identifier alone":                       "The answer says General MFA and nothing else.",
	"the user was authenticated again":                   "The IdP authenticated the user again.",
	"error returned: the device was not accepted (A-1)":  "The IdP returned an error: it does not take the remembered device as a factor, which is allowed.",
	"no Phishing-Resistant identifier asserted":          "The answer does not claim Phishing-Resistant MFA.",
	"second factor skipped on a remembered device":       "The IdP skipped the second factor on a remembered device, which is allowed.",
	"session reused":                                     "The IdP answered from the session, which is allowed.",
	"session not reused":                                 "The IdP asked for something again, which is allowed.",
	"errorURL absent":                                    "The metadata has no errorURL. It is only encouraged.",
	"AuthnInstant is that of the first exchange":         "The time is that of the first login.",
	"no identifier asserted: the IdP failed closed; what is missing is the error": "The IdP claimed no MFA and let nobody in. What is missing is the error.",
}

// inPlainWords gives the reason of a verdict that is not a failure, or nothing if there is no text for it.
func inPlainWords(reason string) string {
	if s := reasonTexts[reason]; s != "" {
		return s
	}
	if url, ok := strings.CutPrefix(reason, "errorURL present: "); ok {
		return "The metadata has the errorURL " + url
	}
	if which, ok := strings.CutPrefix(reason, "all the factors were asked for again; "); ok {
		return "The IdP asked for all the factors again, so either time is right. " + which + "."
	}
	if strings.Contains(reason, "belongs to neither exchange") {
		return "The time is that of neither login. For information only."
	}
	return ""
}

var citation = regexp.MustCompile(` \(A-\d+\)|breach of A-\d+: `)

// uncited leaves out the decisions that a text of the judge cites: the page states the rules, and docs/ has their reasoning.
func uncited(s string) string { return citation.ReplaceAllString(s, "") }

// explain is inPlainWords with the reason itself as a last resort.
func explain(v suite.Verdict) string {
	if s := inPlainWords(v.Reason); s != "" {
		return s
	}
	return capital(uncited(v.Reason)) + "."
}

// action is what the reader can do about something not judged.
type action string

const (
	finish   action = "Finish"
	doAgain  action = "Repeat"
	runFirst action = "Run"
	declare  action = "Declare"
	none     action = ""
)

type advice struct {
	Action action
	Why    string // it is not judged
	Do     string
	Detail string // of this scenario
}

// advices go by a part of the reason that the judge gives.
var advices = []struct {
	part string
	advice
}{
	{"not run", advice{runFirst, "Not run yet.", "Start from the home page.", ""}},
	{"not started", advice{finish, "A login is left to do.", "Go on from the home page.", ""}},
	{"response refused", advice{doAgain, "The answer of the IdP has a SAML fault, so it proves nothing.", "Correct the fault first.", ""}},
	{"no response yet", advice{finish, "The IdP has not answered yet.", "Finish the login or, if it is stuck, say so in the scenario.", ""}},
	{"the answers are from before the response", advice{finish, "The questions were answered without knowing of the response.", "Open the scenario and confirm or correct the answers.", ""}},
	{"Q-1 not answered", advice{finish, "The suite does not know what the user completed.", "Answer the question in the scenario.", ""}},
	{"Q-2 not answered", advice{finish, "The suite does not know if the user was left stranded.", "Answer the question in the scenario.", ""}},
	{"offered a way forward or back", advice{doAgain, "The user stopped although the IdP offered a way forward or back.", "Take that way.", ""}},
	{"Q-3 not answered", advice{finish, "It is not said if the authenticator asked for a PIN, fingerprint or face. Without a password, it is two factors only if it did.", "Answer the question in the scenario.", ""}},
	{"nobody knows whether the authenticator", advice{doAgain, "It is not known if the authenticator asked for a PIN, fingerprint or face. Without a password, it is two factors only if it did.", "Look at what it asks for, or complete the password too.", ""}},
	{"the authenticator was the only factor", advice{doAgain, "The user completed only the authenticator, without a PIN, fingerprint or face: a single factor.", "Complete the password too, or use an authenticator that asks for one of them. If neither is possible, this user cannot test Phishing-Resistant MFA.", ""}},
	{"may be of the same type", advice{doAgain, "A second factor and an authenticator without a PIN, fingerprint or face may be of the same type.", "Complete the password too.", ""}},
	{"stands for the other factor", advice{doAgain, "The user completed only the authenticator, without a PIN, fingerprint or face, and the remembered device may stand for the other factor.", "Complete the password too.", ""}},
	{"there may have been a session with a password", advice{doAgain, "The time of authentication is from before the login: there may have been a session.", "Start with a fresh browser.", ""}},
	{"used without it this time", advice{doAgain, "The authenticator asked for a PIN, fingerprint or face earlier in the session, but not this time.", "Start with a fresh browser and give it both times.", ""}},
	{"Q-4 not answered", advice{finish, "It is not said where the pause was.", "Answer the question in the scenario.", ""}},
	{"the pause was not between the factors", advice{doAgain, "The pause was not between the two factors, or nobody is sure.", "Enter the password at once and wait after it.", ""}},
	{"it was restarted", advice{doAgain, "A login was restarted, and what the user completed in the lost one may still count.", "Start with a fresh browser.", ""}},
	{"the time of the lost login", advice{doAgain, "A login was restarted, so the time may be that of the lost one.", "Start with a fresh browser.", ""}},
	{"only a second factor was completed", advice{doAgain, "The user completed a second factor without a password: there was a session from before, or it does both factors.", "Start with a fresh browser. If the IdP still asks for no password, use a user with two separate factors.", ""}},
	{"no factor can have been bypassed", advice{doAgain, "The user completed nothing, so there was no factor to skip.", "Complete the password.", ""}},
	{"whether a second factor was asked for", advice{finish, "It is not clear if the IdP asked for a second factor after the password.", "Correct the answers in the scenario.", ""}},
	{"there was a session already", advice{doAgain, "There was a session from before, so the IdP asked for nothing.", "Use a new private window.", ""}},
	{"for a factor of the session and did not complete it", advice{doAgain, "The user did not complete a factor that the IdP asked for again.", "Complete what the IdP asks for.", ""}},
	{"not all the factors were asked for again", advice{none, "The IdP asked for only some factors again and returned an error. That is not judged.", "", ""}},
	{"the clock of the IdP differs", advice{doAgain, "The clocks of the IdP and the suite do not agree.", "Synchronise them, or raise the clock tolerance.", ""}},
	{"is not what the scenario needs", advice{doAgain, "The user did not complete what the scenario needs.", "Follow its instructions.", ""}},
	{"insists on a second factor", advice{none, "The IdP always asks this user for a second factor. Use a user without one.", "", ""}},
	{"did not wait", advice{doAgain, "The user did not wait long enough between the two factors.", "Enter the password at once and wait after it.", ""}},
	{"AuthnInstant cannot be compared", advice{none, "The times cannot be compared: an answer claims no MFA or has no valid time.", "", ""}},
	{"so there was no reuse to judge", advice{none, "The IdP asked for something again, which is allowed, so no session was reused.", "", ""}},
	{"did not reuse the session to answer", advice{none, "The IdP asked for nothing, but did not answer from the session either.", "", ""}},
	{"the tester completed nothing", advice{doAgain, "The user completed nothing.", "Complete what the IdP asks for.", ""}},
	{"no factor was skipped", advice{none, "The IdP asked for the second factor on the remembered device, so nothing was skipped.", "", ""}},
	{"the password was asked for again", advice{none, "The IdP asked for the password again, so either time is right.", "", ""}},
	{"the remembered device replaced nothing", advice{none, "The IdP asked for the authenticator on the remembered device, so nothing was replaced.", "", ""}},
	{"needs the declarations", advice{declare, "The configuration does not declare what it needs.", "Declare that only if it is true.", ""}},
	{"does not fit the current declarations", advice{doAgain, "The settings changed, so the last attempt no longer counts.", "Start again from the home page.", ""}},
	{"nothing in it settled this entry", advice{none, "The case did not come up.", "", ""}},
}

func adviceFor(why string) advice {
	for _, a := range advices {
		if !strings.Contains(why, a.part) {
			continue
		}
		out := a.advice
		switch a.part {
		case "response refused":
			_, out.Detail, _ = strings.Cut(why, "refused: ")
		case "the clock of the IdP differs":
			_, by, _ := strings.Cut(why, "differs by ")
			by, _, _ = strings.Cut(by, ",")
			out.Detail = "they differ by " + by
		}
		if strings.Contains(why, "with a remembered device") {
			out.Do = strings.Replace(out.Do, "with a fresh browser", "with a remembered device and no session", 1)
		}
		return out
	}
	return advice{Action: doAgain, Why: capital(uncited(why)) + ".", Do: "Start again from the home page."}
}

// task is something to do in one or more scenarios for the same reason.
type task struct {
	advice
	Items []taskItem
}

type taskItem struct {
	ID, Title, Detail string
}

var declarationTexts = map[string]string{
	"D-1": "The IdP offers General MFA",
	"D-2": "The IdP offers Phishing-Resistant MFA",
	"D-3": "The IdP skips the second factor on a remembered device",
	"D-4": "User G can complete General MFA",
	"D-5": "User P can complete Phishing-Resistant MFA",
	"D-6": "User P can also complete General MFA",
}

// Brief says that the scenarios are named by their ID alone.
func (t task) Brief() bool {
	return len(t.Items) > 3 && !slices.ContainsFunc(t.Items, func(i taskItem) bool { return i.Detail != "" })
}

// newTasks says how to get what is not judged, and which requirements stay without a result although their scenarios ran.
func newTasks(r *suite.Report) (tasks []task, stuck []suite.EntryReport) {
	open := map[string]bool{}
	for _, e := range r.Entries {
		open[e.ID] = e.Outcome == suite.NotJudged
	}
	waiting := map[string]bool{} // for a scenario that can be done as things are
	covers := map[string][]string{}
	for _, s := range r.Scenarios {
		if sc := suite.Find(s.ID); sc != nil {
			sc, _ = sc.For(r.Declarations)
			covers[s.ID] = sc.Covers
		}
		if a, ok := due(s); ok && a.Action != declare {
			for _, e := range covers[s.ID] {
				waiting[e] = true
			}
		}
	}
	for _, s := range r.Scenarios {
		item := taskItem{ID: s.ID, Title: s.Title}
		a, ok := due(s)
		only := false // to settle something, there is nothing else to do
		for _, e := range covers[s.ID] {
			if open[e] {
				only = only || !waiting[e]
			}
		}
		if !ok || a.Action == declare && !only && !s.Stale {
			continue
		}
		item.Detail = a.Detail
		a.Detail = ""
		i := slices.IndexFunc(tasks, func(t task) bool { return t.advice == a })
		if i < 0 {
			i = len(tasks)
			tasks = append(tasks, task{advice: a})
		}
		tasks[i].Items = append(tasks[i].Items, item)
	}
	order := []action{doAgain, finish, runFirst, declare}
	slices.SortStableFunc(tasks, func(a, b task) int { return slices.Index(order, a.Action) - slices.Index(order, b.Action) })
	for _, t := range tasks {
		for _, i := range t.Items {
			for _, e := range covers[i.ID] {
				waiting[e] = true
			}
		}
	}
	for _, e := range r.Entries {
		if e.Outcome == suite.NotJudged && !waiting[e.ID] {
			stuck = append(stuck, e)
		}
	}
	return tasks, stuck
}

// due is the first thing to do in a scenario, if there is any.
func due(s suite.ScenarioReport) (advice, bool) {
	for _, why := range s.NotJudged {
		a := adviceFor(why)
		if a.Action == declare {
			var needs []string
			for _, d := range s.Missing {
				needs = append(needs, declarationTexts[d]+" ("+d+")")
			}
			a.Why = "Not declared: " + strings.Join(needs, "; ") + "."
			if s.Stale {
				a.Why = "The settings changed, so the last attempt no longer counts. " + a.Why
			}
		}
		if a.Action != none {
			return a, true
		}
	}
	return advice{}, false
}
