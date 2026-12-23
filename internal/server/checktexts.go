package server

// guidance to answer a manual check. Only Profile comes from the profile. What S-nn and R-nn name becomes a link.
type guidance struct {
	ID      string
	Says    string // instead of a question, in what is derived
	NoIf    string // in what is derived
	Profile string
	Steps   []string
	Yes, No string // examples
	Advice  string
	Seen    string // what the suite can tell
	Wrong   string // what a no means
	Against string // what the scenarios saw against a yes
}

type guidanceGroup struct {
	Title, Who, Intro string
	Checks            []guidance
}

var checkGroups = []guidanceGroup{
	{
		Title: "Factors", Who: "IdP administrators and security",
		Intro: "Answer for every way in that ends in a claim of MFA, with its alternatives and exceptions. If one fails, the answer is “no”.",
		Checks: []guidance{
			{
				ID: "R-3.1-a", Profile: "MFA uses at least two of the four types of factors: something the user has, knows, is or does.",
				Steps: []string{
					"Say the type of each factor in each way in.",
					"If there is a single step, find out what it checks. A passkey is two types only if the IdP requires its PIN, fingerprint or face.",
				},
				Yes: "A password and a code from an app.", No: "A password and a security question: the user knows both.",
				Advice:  "On a remembered device the user gives a single factor. That is fine for General MFA, but not for Phishing-Resistant MFA.",
				Seen:    "Whether the user completed a password, a second factor or a phishing-resistant authenticator and, without a password, whether that one asked for a PIN, fingerprint or face. Not the type of the second factor.",
				Wrong:   "Some way in does not combine two types of factors",
				Against: "the IdP claimed MFA when the user had not completed two factors",
			},
			{
				ID: "R-3.2-b", Profile: "The factors must be independent.",
				Steps: []string{
					"For each second factor, find out where it lives and what opens that place. Then do it the other way round.",
					"Look closely at codes by email, SMS to a virtual line and apps with a copy in the cloud.",
				},
				Yes: "The code is made on a phone that the password does not open.", No: "The code goes to the mailbox of the institution, which opens with the same password.",
				Advice: "If users may keep both factors in one password manager, judge what the IdP offers and write the risk in the note.",
				Seen:   "Nothing: the answers of the IdP are the same either way.",
				Wrong:  "One factor can give access to the other",
			},
			{
				ID: "R-3.2-d", Profile: "The combination must mitigate the risks of losing any single factor.",
				Steps: []string{
					"With a test user who already has a second factor, try to get in with only the password. Follow every link of the page.",
					"Then suppose that you have only the phone or the key.",
				},
				Yes: "With a stolen password, the login stops at the second factor.", No: "A key without a PIN is enough to get in.",
				Advice: "SMS codes and push approvals are not a “no” by themselves: General MFA is not meant to stop their interception or push fatigue. Write how many users have no second factor yet: whoever has their password could enrol one.",
				Seen:   "In S-04, whether the IdP returns an error when the second factor is missing. In S-20, whether it claims MFA when that factor is out of order or the user is exempt.",
				Wrong:  "One stolen factor can be enough to complete MFA",
			},
		},
	},
	{
		Title: "Enrolment and recovery", Who: "identity management and the help desk",
		Intro: "Go through four cases: the first enrolment, another factor, a forgotten password and a lost phone.",
		Checks: []guidance{
			{
				ID: "R-3.2-a", Profile: "It may be so. Either answer is fine, and it is only noted.",
				Steps: []string{"Sign in as a new user and follow the enrolment."},
				Yes:   "The IdP asks to register the app in the first login.", No: "The user has to show an identity document in person.",
				Advice: "Write what is asked for and, if it is only the password, any time limit or other protection.",
				Seen:   "Nothing for sure. If the factor was enrolled during S-03 or S-10, write it here.",
			},
			{
				ID: "R-3.2-c", Profile: "The factors must stay independent when one is recovered, replaced or added.",
				Steps: []string{
					"With only the password, try to add a factor and to delete the current one. Once it is deleted, the next may pass for a first enrolment.",
					"Reset the password. Is the phone of the second factor enough?",
					"Compare the written procedure of the help desk for a lost phone with the latest cases.",
				},
				Yes: "Adding another phone needs MFA first.", No: "The password is reset with an SMS to the phone that is the second factor.",
				Advice: "The profile does not say how to identify somebody who lost a factor. Accept a check that depends neither on the other factor nor on facts easy to find out.",
				Seen:   "Nothing: it happens outside the logins of the suite.",
				Wrong:  "One factor can be enough to recover, replace or add another",
			},
		},
	},
	{
		Title: "The phishing-resistant factor", Who: "IdP administrators and security",
		Intro: "Answer for each factor that the IdP takes as phishing-resistant, not for the combination. If one fails, the answer is “no”.",
		Checks: []guidance{
			{
				ID: "R-3.5-a", Profile: "Only the legitimate user, dealing directly with the intended verifier, can complete the login, even if an attacker sends them to a false one.",
				Steps: []string{
					"Look in its documentation for whether the credential is bound to the domain or the key of the IdP. The technique has to stop it, not the care of the user.",
					"See which domains the IdP accepts for it.",
				},
				Yes: "A passkey registered for the domain of the IdP: the browser does not offer it on another.", No: "A push approval, even with a number to type: the user can approve the login of the attacker.",
				Seen:  "In S-08, that the login exists, not that it resists. The suite takes the word of the tester.",
				Wrong: "A factor taken as phishing-resistant works on a false page",
			},
			{
				ID: "R-3.5-b", Profile: "It must not rely on shared secrets, or on valid outputs that a remote attacker could capture, replay or make the user reveal.",
				Steps: []string{"See what is sent at login. If the user could read it out over the phone, the answer is “no”."},
				Yes:   "The key signs a challenge that serves only for that login and that domain.", No: "A six-digit code, by SMS or from an app.",
				Advice: "The challenge of a passkey is fine: it is of no use once captured. Write what it takes to register a key: with only a password and a code, a deceived user could end up with the key of the attacker in the account.",
				Seen:   "Nothing.",
				Wrong:  "A factor taken as phishing-resistant sends something that can be captured or replayed",
			},
		},
	},
	{
		Title: "The claim is true", Who: "IdP administrators",
		Checks: []guidance{
			{ID: "R-3.4-a", Says: "Every way in that the IdP takes for General MFA qualifies as such", NoIf: "any of them is", Wrong: "Not every way in qualifies as General MFA"},
			{ID: "R-3.5-c", Says: "Every way in that the IdP takes for Phishing-Resistant MFA qualifies as such", NoIf: "R-3.5-a or R-3.5-b is", Wrong: "Not every way in qualifies as Phishing-Resistant MFA"},
			{
				ID: "R-4.1-b", Profile: "The identifier represents an authentication that meets the requirements of General MFA.",
				Steps: []string{
					"Find the rule that sets AuthnContextClassRef. Does it depend on the factors completed, or is it fixed by SP, group or policy?",
					"Look for exceptions: exempt users, trusted networks, an outage of the MFA service, logins delegated to another IdP.",
					"Take some logins with the identifier from the log, and check that they have the second factor, then or earlier in the session.",
				},
				Yes: "An exempt user gets an error when General MFA is requested.", No: "On the campus network the second factor is skipped, and the identifier is sent anyway.",
				Advice:  "Skipping the second factor on a remembered device is fine here. Write the rule, the exceptions and how many logins you looked at, without names.",
				Seen:    "S-02, S-04 and S-07 try without the second factor; S-10 shows if the IdP forgets to ask for it, and S-20 tries an exempt user or a service that is down. Not the exceptions that nobody tried.",
				Wrong:   "The IdP claims General MFA that was not completed",
				Against: "the IdP claimed General MFA when the user had not completed it",
			},
			{
				ID: "R-4.1-d", Profile: "The identifier represents an authentication that meets the requirements of Phishing-Resistant MFA.",
				Steps: []string{
					"Take the steps of R-4.1-b with this identifier.",
					"See what is sent if the user chooses another method and uses a code, and on a remembered device.",
				},
				Yes: "With a code, the IdP returns an error.", No: "The identifier is sent because the user has a key registered, although they did not use it.",
				Advice:  "A remembered device does not stand for the phishing-resistant factor.",
				Seen:    "S-06 and S-13 try without the authenticator, and S-19 on a remembered device.",
				Wrong:   "The IdP claims Phishing-Resistant MFA that was not completed",
				Against: "the IdP claimed Phishing-Resistant MFA when the user had not completed it",
			},
		},
	},
	{
		Title: "Time of authentication", Who: "IdP administrators",
		Intro: "Both are about where the IdP takes AuthnInstant from, so ask once.",
		Checks: []guidance{
			{
				ID: "R-4.2.4-c", Profile: "Whoever configures the software should keep such features from influencing the time.",
				Steps: []string{
					"See if the IdP can remember devices. If it cannot, the answer is “yes”.",
					"If it can, find out what time it sends when the cookie replaces the second factor.",
				},
				Yes: "The time when the user typed the password.", No: "The time when the IdP read the cookie.",
				Seen:    "The effect, in R-4.2.4-b, by S-18. If that went well, check that the configuration is the same for every SP.",
				Wrong:   "Remembering a device changes the time of authentication",
				Against: "on a remembered device, the IdP sent the time of a login in which the user did nothing",
			},
			{
				ID: "R-4.2.4.3-a", Profile: "Any factor behind the time should need interaction, such as typing a password or touching a key.",
				Steps: []string{
					"Look for ways in where the user does nothing: the automatic login of a corporate computer, a certificate presented by itself, a trusted network.",
					"See if any of them sets the time.",
				},
				Yes: "The time when the user typed the password or touched the key.", No: "The time of the automatic login from a computer of the domain.",
				Seen:    "In S-03, S-08 and S-09, whether the time fits what the user did. Not the automatic ways in that nobody used.",
				Wrong:   "The time can come from a factor without any action of the user",
				Against: "the IdP sent the time of a login in which the user did nothing",
			},
		},
	},
	{
		Title: "Forced authentication", Who: "whoever runs the suite",
		Intro: "Answer both with S-17 at hand. Only logins where a strength of the profile is requested or claimed count.",
		Checks: []guidance{
			{
				ID: "R-4.2.5-b", Profile: "The IdP should authenticate the user at once with all the required factors.",
				Steps: []string{
					"In the second login of S-17, did it ask for the password and the second factor?",
					"Repeat it on a remembered device and, if there is one, with the phishing-resistant authenticator: S-17 tries a single way in.",
				},
				Yes: "It asks for the password and the code again.", No: "It asks only for the password and takes the earlier code.",
				Advice:  "The required factors are those of the strength that the SP requests.",
				Seen:    "The answer for the way in that S-17 tried.",
				Wrong:   "Forced authentication does not ask for every factor again",
				Against: "the IdP did not ask for every factor again",
			},
			{
				ID: "R-4.2.5-c", Profile: "Each of those factors should need interaction by the user.",
				Steps: []string{"In the same test, see if some factor was taken as done by itself."},
				Yes:   "The user types the password and approves the notification.", No: "The user types the password, and the cookie of a remembered device replaces the second factor.",
				Advice:  "With a passkey, one fingerprint covers two factors. Take it as a “yes” and write it down.",
				Seen:    "In S-17, what was asked for and completed, not the gesture.",
				Wrong:   "Forced authentication takes some factor without any action of the user",
				Against: "the IdP claimed MFA without asking for every factor again",
			},
		},
	},
}
