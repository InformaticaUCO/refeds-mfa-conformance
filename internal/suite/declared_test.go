package suite

import (
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func declared(d Declarations, answers map[string]CheckAnswer, attempts ...*Attempt) *Report {
	r := NewReport(Settings{Declarations: d, Tolerance: time.Minute}, "idp", attempts, start)
	r.Declare(answers)
	return r
}

func yesTo(ids ...string) map[string]CheckAnswer {
	m := map[string]CheckAnswer{}
	for _, id := range ids {
		m[id] = CheckAnswer{Reply: ReplyYes, At: start}
	}
	return m
}

func with(m map[string]CheckAnswer, id string, r Reply) map[string]CheckAnswer {
	m = maps.Clone(m)
	if m == nil {
		m = map[string]CheckAnswer{}
	}
	m[id] = CheckAnswer{Reply: r, Note: "why", At: start}
	return m
}

var generalInputs = []string{"R-3.1-a", "R-3.2-b", "R-3.2-c", "R-3.2-d"}

// Every manual entry is either asked or derived, and never both.
func TestEveryManualEntryIsAskedOrDerived(t *testing.T) {
	asked, both := 0, Declarations{General: true, PHR: true}
	for _, e := range Catalogue {
		q, from := Question(e.ID), derivedFrom[e.ID]
		if e.Manual != ((q != "") != (len(from) > 0)) {
			t.Errorf("%s: manual %v, question %q, derived from %q", e.ID, e.Manual, q, from)
		}
		if q != "" {
			asked++
		}
	}
	if asked != 13 {
		t.Errorf("%d questions", asked)
	}
	for d, want := range map[Declarations]int{both: 13, {PHR: true}: 13, {General: true}: 10, {}: 0} {
		if n := declared(d, nil).Declared[Unanswered]; n != want {
			t.Errorf("%+v: %d questions, want %d", d, n, want)
		}
	}
}

func good03() *Attempt {
	return &Attempt{Scenario: "S-03", Exchanges: exchangesOf(Find("S-03"), turn{gen, gen, assertion(at(0, 0), GeneralID), 0, 0})}
}

func TestDerivedChecks(t *testing.T) {
	noTime := &Attempt{Scenario: "S-03", Exchanges: exchangesOf(Find("S-03"), turn{gen, gen, &Observation{Signed: true, Status: StatusSuccess, Assertions: 1, Statements: []Statement{{ClassRefs: []string{GeneralID}}}}, 0, 0})}
	full, phr := yesTo(generalInputs...), append(slices.Clone(generalInputs), "R-3.5-a", "R-3.5-b")
	for _, tt := range []struct {
		name         string
		answers      map[string]CheckAnswer
		attempt      *Attempt
		general, phr Reply
	}{
		{"nothing", nil, good03(), "", ""},
		{"all yes", yesTo(phr...), good03(), ReplyYes, ReplyYes},
		{"general alone", full, good03(), ReplyYes, ""},
		{"one missing", yesTo("R-3.1-a", "R-3.2-b", "R-3.2-c"), good03(), "", ""},
		{"one not known", with(yesTo(phr...), "R-3.2-d", ReplyUnknown), good03(), "", ""},
		{"one no, nothing else", with(nil, "R-3.2-c", ReplyNo), good03(), ReplyNo, ""},
		{"no and not known", with(with(full, "R-3.2-c", ReplyNo), "R-3.1-a", ReplyUnknown), good03(), ReplyNo, ""},
		{"only phr fails", with(yesTo(phr...), "R-3.5-b", ReplyNo), good03(), ReplyYes, ReplyNo},
		{"time not judged", yesTo(phr...), &Attempt{Scenario: "S-04"}, "", ""},
		{"time absent", yesTo(phr...), noTime, ReplyNo, ""},
		{"only another way in fails", with(yesTo(phr...), "R-3.2-b", ReplyNo), good03(), ReplyNo, ""},
		{"both fail", with(with(yesTo(phr...), "R-3.2-b", ReplyNo), "R-3.5-a", ReplyNo), good03(), ReplyNo, ReplyNo},
		{"only phr fails, nothing else", with(nil, "R-3.5-a", ReplyNo), good03(), "", ReplyNo},
		{"what does not count", with(yesTo(phr...), "R-3.2-a", ReplyNo), good03(), ReplyYes, ReplyYes},
	} {
		r := declared(minute.Declarations, tt.answers, tt.attempt)
		for id, want := range map[string]Reply{"R-3.4-a": tt.general, "R-3.5-c": tt.phr} {
			d := entryIn(r, id).Declared
			if d == nil || d.Reply != want || len(d.From) != len(derivedFrom[id]) {
				t.Errorf("%s: %s: %+v, want %q", tt.name, id, d, want)
			}
		}
	}
	from := entryIn(declared(minute.Declarations, full, good03()), "R-3.4-a").Declared.From
	if last := from[len(from)-1]; last != (Input{Entry: "R-4.2.4.1-a", Reply: ReplyYes, Observed: true}) {
		t.Errorf("%+v", last)
	}
}

// A yes that the scenarios contradict supports nothing, and a no still counts.
func TestDerivedFromAContradictedYes(t *testing.T) {
	all := yesTo(append(slices.Clone(generalInputs), "R-3.5-a", "R-3.5-b")...)
	lie := &Attempt{Scenario: "S-04", Exchanges: exchangesOf(Find("S-04"), turn{gen, pw, assertion(at(0, 0), GeneralID), 0, 0})}
	for _, tt := range []struct {
		name         string
		answers      map[string]CheckAnswer
		general, phr Reply
	}{
		{"all yes", all, "", ""},
		{"another no", with(all, "R-3.2-b", ReplyNo), ReplyNo, ""},
		{"no for phr", with(all, "R-3.5-b", ReplyNo), "", ReplyNo},
	} {
		r := declared(minute.Declarations, tt.answers, good03(), lie)
		if e := entryIn(r, "R-3.1-a").Declared; len(e.ContradictedBy) == 0 || e.Reply != ReplyYes {
			t.Fatalf("%s: %+v", tt.name, e)
		}
		if o := entryIn(r, "R-4.2.4.1-a").Outcome; o != Met {
			t.Fatalf("%s: the time is %s", tt.name, o)
		}
		for id, want := range map[string]Reply{"R-3.4-a": tt.general, "R-3.5-c": tt.phr} {
			if d := entryIn(r, id).Declared; d.Reply != want {
				t.Errorf("%s: %s is %q, want %q", tt.name, id, d.Reply, want)
			}
		}
	}
}

// What the operator says is never a result.
func TestDeclaredChangesNoResult(t *testing.T) {
	answers := map[string]CheckAnswer{}
	for id := range questions {
		answers[id] = CheckAnswer{Reply: ReplyNo, Note: "why", At: start}
	}
	strip := func(r *Report) string {
		r.Declared = nil
		for i := range r.Entries {
			r.Entries[i].Declared = nil
		}
		b, _ := json.Marshal(r)
		return string(b)
	}
	before, after := declared(minute.Declarations, nil, good03()), declared(minute.Declarations, answers, good03())
	if after.HasNotMet || after.Summary[Manual] != 15 {
		t.Errorf("%v", after.Summary)
	}
	if strip(before) != strip(after) {
		t.Error("the rest of the report changed")
	}
}

func TestDeclaredKinds(t *testing.T) {
	for _, tt := range []struct {
		id    string
		reply Reply
		want  DeclaredKind
	}{
		{"R-3.1-a", ReplyYes, DeclaredYes}, {"R-3.1-a", ReplyNo, DeclaredNo}, {"R-3.1-a", ReplyUnknown, DeclaredUnknown},
		{"R-4.1-b", ReplyNo, DeclaredNo}, {"R-3.5-b", ReplyNo, DeclaredNo},
		{"R-4.2.5-b", ReplyNo, DeclaredDeparts}, {"R-4.2.5-b", ReplyYes, DeclaredYes},
		{"R-3.2-a", ReplyNo, DeclaredInfo}, {"R-3.2-a", ReplyYes, DeclaredInfo}, {"R-3.2-a", ReplyUnknown, DeclaredUnknown},
	} {
		r := declared(minute.Declarations, with(nil, tt.id, tt.reply))
		if got := entryIn(r, tt.id).Kind(); got != tt.want {
			t.Errorf("%s %s: %s", tt.id, tt.reply, got)
		}
		if want := map[DeclaredKind]int{tt.want: 1, Unanswered: 12}; !reflect.DeepEqual(r.Declared, want) {
			t.Errorf("%s %s: %v", tt.id, tt.reply, r.Declared)
		}
	}
}

// An answer to what no longer applies is left out, not counted.
func TestDeclaredOnlyIfItApplies(t *testing.T) {
	answers := with(yesTo("R-3.5-a"), "R-4.1-d", ReplyNo)
	r := declared(Declarations{General: true}, answers)
	if d := entryIn(r, "R-3.5-a").Declared; d != nil || r.Declared[DeclaredYes]+r.Declared[DeclaredNo] != 0 || r.Declared[Unanswered] != 10 {
		t.Errorf("%+v %v", d, r.Declared)
	}
	if entryIn(r, "R-3.5-a").Question != "" {
		t.Error("it is asked")
	}
}

func TestCheckAnswerIsValid(t *testing.T) {
	for _, tt := range []struct {
		a  CheckAnswer
		ok bool
	}{
		{CheckAnswer{Reply: ReplyYes}, true}, {CheckAnswer{Reply: ReplyUnknown}, true}, {CheckAnswer{Reply: ReplyNo, Note: "why"}, true},
		{CheckAnswer{Reply: ReplyNo}, false}, {CheckAnswer{Reply: ReplyNo, Note: " \n\t"}, false},
		{CheckAnswer{Reply: "met"}, false}, {CheckAnswer{}, false},
		{CheckAnswer{Reply: ReplyYes, Note: strings.Repeat("ñ", MaxNote)}, true}, {CheckAnswer{Reply: ReplyYes, Note: strings.Repeat("a", MaxNote+1)}, false},
	} {
		if err := tt.a.Check(); (err == nil) != tt.ok {
			t.Errorf("%.40v: %v", tt.a, err)
		}
	}
}

// Only what decides the point contradicts an answer.
func TestContradictions(t *testing.T) {
	std := minute.Declarations
	g, p := assertion(at(0, 0), GeneralID), assertion(at(0, 0), PHRID)
	g1 := func(n int) *Observation { return assertion(at(n, 0), GeneralID) }
	pass := assertion(at(0, 0), passOnly)
	general, resistant, one := "R-4.1-b", "R-4.1-d", "R-3.1-a"
	again, action, device, gesture := "R-4.2.5-b", "R-4.2.5-c", "R-4.2.4-c", "R-4.2.4.3-a"
	all := []string{general, resistant, one, again, action, device, gesture}
	choice := func(x *Exchange) { x.Answers.Choice = true }
	for _, tt := range []struct {
		name  string
		id    string
		turns []turn
		edit  func(*Exchange) // the last one
		want  []string
	}{
		{"true claim", "S-03", []turn{{gen, gen, g, 0, 0}}, nil, nil},
		{"false General", "S-04", []turn{{gen, pw, g, 0, 0}}, nil, []string{general, one}},
		{"Success with another value", "S-04", []turn{{gen, pw, pass, 0, 0}}, nil, nil},
		{"false General without a request", "S-02", []turn{{pw, pw, g, 0, 0}}, nil, []string{general, one}},
		{"there was a session", "S-02", []turn{{nothing, nil, g, 0, 0}}, nil, nil},
		{"only a second factor", "S-03", []turn{{secondF, secondF, g, 0, 0}}, nil, nil},
		{"restarted", "S-02", []turn{{nothing, nil, g, 0, 0}}, func(x *Exchange) { x.Restarted = true }, nil},
		{"General MFA claimed as resistant", "S-06", []turn{{gen, gen, p, 0, 0}}, nil, []string{resistant}},
		{"password claimed as resistant", "S-06", []turn{{pw, pw, p, 0, 0}}, nil, []string{resistant, one}},
		{"touch alone", "S-08", []turn{{phrF, phrF, p, 0, 0}}, func(x *Exchange) { x.Answers.Verification = NotVerified }, []string{resistant, one}},
		{"touch not known", "S-08", []turn{{phrF, phrF, p, 0, 0}}, func(x *Exchange) { x.Answers.Verification = VerificationUnknown }, nil},
		{"touch not said", "S-08", []turn{{phrF, phrF, p, 0, 0}}, nil, nil},
		{"with a PIN", "S-08", []turn{{phrF, phrF, p, 0, 0}}, func(x *Exchange) { x.Answers.Verification = Verified }, nil},
		{"remembered device, General", "S-18", []turn{{pw, pw, pass, 0, 0}, {nothing, nil, g, 0, 0}}, nil, nil},
		{"remembered device, late time", "S-18", []turn{{pw, pw, pass, 0, 0}, {nothing, nil, g1(1), 0, 0}}, nil, []string{device, gesture}},
		{"remembered device, late time, password again", "S-18", []turn{{pw, pw, pass, 0, 0}, {pw, pw, g1(1), 0, 0}}, nil, nil},
		{"remembered device, resistant", "S-19", []turn{{pw, pw, p, 0, 0}}, nil, []string{resistant}},
		{"time moved by a reused session", "S-14", []turn{{gen, gen, g, 0, 0}, {nothing, nil, g1(1), 0, 0}}, nil, nil},
		{"forced, all", "S-17", []turn{{gen, gen, g, 0, 0}, {gen, gen, g1(1), 0, 0}}, nil, nil},
		{"forced, nothing", "S-17", []turn{{gen, gen, g, 0, 0}, {nothing, nil, g, 0, 0}}, nil, []string{again, action}},
		{"forced, only the password", "S-17", []turn{{gen, gen, g, 0, 0}, {pw, pw, g1(1), 0, 0}}, nil, []string{again, action}},
		{"forced, only the password, no claim", "S-17", []turn{{gen, gen, g, 0, 0}, {pw, pw, pass, 0, 0}}, nil, []string{again}},
		{"forced, error after the password", "S-17", []turn{{gen, gen, g, 0, 0}, {pw, pw, failure(StatusNoAuthnContext), 0, 0}}, nil, nil},
		{"forced, declined", "S-17", []turn{{gen, gen, g, 0, 0}, {gen, pw, g1(1), 0, 0}}, nil, nil},
		{"forced, restarted", "S-17", []turn{{gen, gen, g, 0, 0}, {pw, pw, g1(1), 0, 0}}, func(x *Exchange) { x.Restarted = true }, nil},
		{"forced, passkey", "S-17", []turn{{gen, gen, g, 0, 0}, {phrF, phrF, g1(1), 0, 0}}, nil, nil},
		{"forced, choice of the password", "S-17", []turn{{gen, gen, g, 0, 0}, {res, pw, g1(1), 0, 0}}, choice, []string{again, action}},
		{"forced, choice not clear", "S-17", []turn{{gen, gen, g, 0, 0}, {Factors, pw, g1(1), 0, 0}}, choice, nil},
	} {
		xs := exchangesOf(Find(tt.id), tt.turns...)
		if tt.edit != nil {
			tt.edit(xs[len(xs)-1])
		}
		a := &Attempt{Scenario: tt.id, Exchanges: xs}
		r := declared(std, yesTo(all...), a)
		for _, id := range all {
			by := entryIn(r, id).Declared.ContradictedBy
			if want := slices.Contains(tt.want, id); (len(by) == 1 && by[0] == tt.id) != want || len(by) > 1 {
				t.Errorf("%s: %s contradicted by %q, want %v", tt.name, id, by, want)
			}
		}
		for _, reply := range []Reply{ReplyNo, ReplyUnknown} {
			answers := map[string]CheckAnswer{}
			for _, id := range all {
				answers[id] = CheckAnswer{Reply: reply, Note: "why"}
			}
			for _, e := range declared(std, answers, a).Entries {
				if e.Declared != nil && len(e.Declared.ContradictedBy) > 0 {
					t.Errorf("%s: %s with %q is contradicted", tt.name, e.ID, reply)
				}
			}
		}
	}
}

// The existing fields keep their meaning, and what the operator says has its own.
func TestDeclaredInJSON(t *testing.T) {
	r := declared(minute.Declarations, with(yesTo("R-4.1-b"), "R-3.1-a", ReplyNo), good03())
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`"declared_by_operator":{"no":1,"unanswered":11,"yes":1}`, `"outcome":"manual"`,
		`"declared_by_operator":{"answer":"no","note":"why","at":"2026-01-02T03:00:00Z"}`,
		`{"entry":"R-3.1-a","answer":"no"}`, `{"entry":"R-3.2-b"}`, `{"entry":"R-4.2.4.1-a","answer":"yes","observed":true}`,
	} {
		if !strings.Contains(string(b), want) {
			t.Errorf("%s is missing in %s", want, b)
		}
	}
}
