package suite

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// Reply is what the operator answers to a manual check. In a derived one, empty means open.
type Reply string

// Replies. A yes means that the entry is met, except in R-3.2-a, where either is fine.
const (
	ReplyYes     Reply = "yes"
	ReplyNo      Reply = "no"
	ReplyUnknown Reply = "unknown"
)

// CheckAnswer is the statement of the operator about a manual check.
type CheckAnswer struct {
	Reply Reply     `json:"answer"`
	Note  string    `json:"note,omitempty"`
	At    time.Time `json:"at"`
}

// MaxNote is the longest note, in characters.
const MaxNote = 1000

// Check says why the answer is not valid, if it is not.
func (a CheckAnswer) Check() error {
	switch {
	case a.Reply != ReplyYes && a.Reply != ReplyNo && a.Reply != ReplyUnknown:
		return fmt.Errorf("the answer has to be yes, no or unknown, not %q", a.Reply)
	case a.Reply == ReplyNo && strings.TrimSpace(a.Note) == "":
		return errors.New("a “no” needs a note")
	case utf8.RuneCountInString(a.Note) > MaxNote:
		return fmt.Errorf("the note has more than %d characters", MaxNote)
	}
	return nil
}

// questions of the manual checks that are asked.
var questions = map[string]string{
	"R-3.1-a":     "Does every way in combine at least two types of factors: something the user has, knows, is or does?",
	"R-3.2-a":     "Can users enrol their first additional factor with only the password?",
	"R-3.2-b":     "Is it impossible to reach one factor by having only the other?",
	"R-3.2-c":     "Once a user has a second factor, does it take more than one of their factors to recover, replace or add another?",
	"R-3.2-d":     "If an attacker gets one factor, whichever it is, is MFA still out of their reach?",
	"R-3.5-a":     "Does the factor fail if the user tries it on a page that imitates the IdP?",
	"R-3.5-b":     "Does the factor work without sending anything that a remote attacker could capture, replay or ask the user for?",
	"R-4.1-b":     "Does the IdP claim General MFA only when the user has really completed a valid way in?",
	"R-4.1-d":     "Does the IdP claim Phishing-Resistant MFA only when the user has really used a phishing-resistant factor within a complete MFA?",
	"R-4.2.4-c":   "Is the IdP set up so that remembering a device does not change the time that it sends?",
	"R-4.2.4.3-a": "Does the time always come from a factor that needed an action of the user?",
	"R-4.2.5-b":   "When an SP requests MFA and forces authentication, does the IdP ask for all the required factors again?",
	"R-4.2.5-c":   "In a forced login, does every factor need an action of the user?",
}

// derivedFrom has the definitions, which are not asked, with what they follow from (A-16).
var derivedFrom = map[string][]string{
	"R-3.4-a": {"R-3.1-a", "R-3.2-b", "R-3.2-c", "R-3.2-d", "R-4.2.4.1-a"},
	"R-3.5-c": {"R-3.4-a", "R-3.5-a", "R-3.5-b"},
}

// Question of a manual check, or nothing if the entry is not asked.
func Question(entry string) string { return questions[entry] }

// Declared is what the operator says about a manual entry, or what follows from it. It is never a verdict.
type Declared struct {
	Reply          Reply     `json:"answer,omitempty"`
	Note           string    `json:"note,omitempty"`
	At             time.Time `json:"at,omitzero"`
	From           []Input   `json:"derived_from,omitempty"`
	ContradictedBy []string  `json:"contradicted_by,omitempty"` // scenarios
}

// Input is an entry that a definition follows from.
type Input struct {
	Entry    string `json:"entry"`
	Reply    Reply  `json:"answer,omitempty"`
	Observed bool   `json:"observed,omitempty"` // by the scenarios, not declared
}

// DeclaredKind says what an answer means for its entry.
type DeclaredKind string

// Kinds.
const (
	DeclaredNo      DeclaredKind = "no"
	DeclaredDeparts DeclaredKind = "no_to_recommendation"
	DeclaredUnknown DeclaredKind = "unknown"
	Unanswered      DeclaredKind = "unanswered"
	DeclaredYes     DeclaredKind = "yes"
	DeclaredInfo    DeclaredKind = "for_information"
)

// Kind of the answer to a manual entry.
func (e EntryReport) Kind() DeclaredKind {
	switch {
	case e.Declared == nil || e.Declared.Reply == "":
		return Unanswered
	case e.Declared.Reply == ReplyUnknown:
		return DeclaredUnknown
	case e.Level == Info:
		return DeclaredInfo
	case e.Declared.Reply == ReplyYes:
		return DeclaredYes
	case e.Level == Should:
		return DeclaredDeparts
	}
	return DeclaredNo
}

// Declare adds what the operator says about the manual entries that apply. It changes no outcome.
func (r *Report) Declare(answers map[string]CheckAnswer) {
	r.Declared = map[DeclaredKind]int{}
	replies, doubtful := map[string]Reply{}, map[string]bool{}
	for i := range r.Entries {
		e := &r.Entries[i]
		if e.Question = ""; e.Outcome != Manual {
			replies[e.ID] = map[Outcome]Reply{Met: ReplyYes, NotMet: ReplyNo}[e.Outcome]
			continue
		}
		if e.Question = Question(e.ID); e.Question == "" {
			continue
		}
		e.Declared = nil
		if a, ok := answers[e.ID]; ok {
			e.Declared = &Declared{Reply: a.Reply, Note: a.Note, At: a.At}
			if a.Reply == ReplyYes {
				e.Declared.ContradictedBy = r.against(e.ID)
				doubtful[e.ID] = len(e.Declared.ContradictedBy) > 0
			}
			replies[e.ID] = a.Reply
		}
		r.Declared[e.Kind()]++
	}
	for i := range r.Entries { // in the order of the catalogue, so R-3.5-c finds R-3.4-a
		e := &r.Entries[i]
		if from := derivedFrom[e.ID]; e.Outcome == Manual && from != nil {
			e.Declared = derive(e.ID, from, replies, doubtful)
			replies[e.ID] = e.Declared.Reply
		}
	}
}

// derive says yes only if everything is, with no contradiction, and no if something that decides it is.
func derive(of string, from []string, replies map[string]Reply, doubtful map[string]bool) *Declared {
	d := &Declared{Reply: ReplyYes}
	for _, id := range from {
		in := Input{Entry: id, Reply: replies[id], Observed: !entry(id).Manual}
		d.From = append(d.From, in)
		elsewhere := of == "R-3.5-c" && id == "R-3.4-a" // its no may come from a way in that is not phishing-resistant
		if in.Reply == ReplyNo && !elsewhere {
			d.Reply = ReplyNo
		} else if (in.Reply != ReplyYes || doubtful[id]) && d.Reply != ReplyNo {
			d.Reply = ""
		}
	}
	return d
}

// against lists the scenarios that show that a yes is wrong.
func (r *Report) against(id string) (out []string) {
	for _, s := range r.Scenarios {
		if slices.Contains(s.against, id) {
			out = append(out, s.ID)
		}
	}
	return out
}

// against lists the manual entries that the exchange shows not to be so, and none if there is any doubt.
func (x *exchange) against(s *Scenario, i int) (out []string) {
	if x.known {
		remembered := s.ID == "S-19" || s.ID == "S-18" && i == 1 // the device may stand for a factor (A-1)
		if x.has(PHRID) && x.performed < phishingResistant {
			out = append(out, "R-4.1-d")
		}
		if x.has(GeneralID) && x.performed < generalMFA && !remembered {
			out = append(out, "R-4.1-b")
		}
		if x.hasIdentifier() && x.performed < generalMFA && !remembered {
			out = append(out, "R-3.1-a")
		}
	}
	if x.forcedShort() {
		out = append(out, "R-4.2.5-b")
		if x.hasIdentifier() {
			out = append(out, "R-4.2.5-c")
		}
	}
	return out
}

// forcedShort says that a forced login went well although the IdP did not ask for every factor of the strength requested (A-5).
func (x *exchange) forcedShort() bool {
	if !x.ForceAuthn || x.Restarted || !x.isSuccess() || x.Response.Assertions == 0 {
		return false
	}
	asked := x.Answers.Asked
	if x.Answers.Choice {
		if _, sure := x.Answers.AskedBeyond(SecondFactor, PHRFactor); !sure || len(x.Answers.Completed) == 0 {
			return false
		}
		asked = x.Answers.Completed
	}
	return !x.Request.reachedBy(session{done: asked, verified: true, distinct: true}.strength())
}
