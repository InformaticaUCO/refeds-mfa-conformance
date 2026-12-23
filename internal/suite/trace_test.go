package suite

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func doc(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("../../docs/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

var (
	entryID = regexp.MustCompile(`R-[\d.]+-[a-z]`)
	declID  = regexp.MustCompile(`D-\d`)
	keyword = regexp.MustCompile(`MUST|SHOULD|MAY|recommendation`)
)

func field(block, name string) string {
	m := regexp.MustCompile(`(?m)^- \*\*` + name + `\*\*: (.*)$`).FindStringSubmatch(block)
	if m == nil {
		return ""
	}
	return m[1]
}

func section(s, from, to string) string {
	_, s, _ = strings.Cut(s, from)
	s, _, _ = strings.Cut(s, to)
	return s
}

func TestCatalogueMatchesRequirements(t *testing.T) {
	var ids []string
	for _, block := range strings.Split(doc(t, "requirements.md"), "\n#### ")[1:] {
		id := entryID.FindString(block)
		scope := field(block, "Scope")
		if strings.HasPrefix(scope, "Out") {
			continue
		}
		ids = append(ids, id)
		e := entry(id)
		if e == nil {
			t.Errorf("%s is in the document but not in the code", id)
			continue
		}
		if manual := strings.HasPrefix(scope, "Manual"); manual != e.Manual {
			t.Errorf("%s: manual is %v in the document", id, manual)
		}
		level := field(block, "Level")
		if eff := field(block, "Effective level"); eff != "" {
			level = eff
		}
		want := map[string]Level{"MUST": Must, "SHOULD": Should, "MAY": Info, "recommendation": Info}[keyword.FindString(level)]
		if id == "R-4.2.3.2-c" { // the level of each entry of §4.2.4; its checks are those of the SHOULD
			want = Should
		}
		if strings.HasPrefix(level, "binding") {
			want = Must
		}
		if want != e.Level {
			t.Errorf("%s: level %q in the code, %q in the document", id, e.Level, level)
		}
	}
	for _, e := range Catalogue {
		if !slices.Contains(ids, e.ID) {
			t.Errorf("%s is in the code but not in the document", e.ID)
		}
	}
}

func TestScenariosMatchDocument(t *testing.T) {
	s, _, _ := strings.Cut(doc(t, "scenarios.md"), "\n## Coverage")
	blocks := strings.Split(s, "\n### ")[1:]
	byID := map[string]string{}
	for _, b := range blocks {
		byID[b[:4]] = b
	}
	if len(blocks) != len(Scenarios) {
		t.Fatalf("%d scenarios in the document, %d in the code", len(blocks), len(Scenarios))
	}
	// "those of S-04", "that of S-15"
	resolve := func(b, name string) string {
		v := field(b, name)
		if m := regexp.MustCompile(`^(?:those|that) of (S-\d\d)$`).FindStringSubmatch(v); m != nil {
			return field(byID[m[1]], name)
		}
		return v
	}
	for i, b := range blocks {
		sc := Scenarios[i]
		title, _, _ := strings.Cut(b, "\n")
		if title != sc.ID+" "+sc.Title {
			t.Errorf("%q in the document, %q in the code", title, sc.ID+" "+sc.Title)
		}
		if c := field(b, "Covers"); c != strings.Join(sc.Covers, ", ") {
			t.Errorf("%s: covers %s in the document, %v in the code", sc.ID, c, sc.Covers)
		}
		pre := resolve(b, "Preconditions")
		if pre != sc.Preconditions {
			t.Errorf("%s: preconditions differ", sc.ID)
		}
		if got := resolve(b, "Browser"); got != sc.Browser {
			t.Errorf("%s: browser instruction differs", sc.ID)
		}
		main, _, _ := strings.Cut(pre, "Without D-1")
		if d := declID.FindAllString(main, -1); !slices.Equal(d, sc.Needs) {
			t.Errorf("%s: needs %v in the document, %v in the code", sc.ID, d, sc.Needs)
		}
		var steps []string
		for _, st := range sc.Steps {
			s := "`" + string(st.Request) + "`"
			if st.ForceAuthn {
				s += " with `ForceAuthn=\"true\"`"
			}
			steps = append(steps, s)
		}
		req := strings.TrimSuffix(field(b, "Request"), " in the session")
		if len(steps) > 0 && req != strings.Join(steps, ", then ") {
			t.Errorf("%s: request %q in the document, %q in the code", sc.ID, req, strings.Join(steps, ", then "))
		}
	}
}

func TestEveryEntryInScopeHasAScenario(t *testing.T) {
	table := section(doc(t, "scenarios.md"), "| Entry | Scenarios |", "\n## ")
	for _, e := range Catalogue {
		var by []string
		for _, s := range Scenarios {
			if slices.Contains(s.Covers, e.ID) {
				by = append(by, s.ID)
			}
		}
		if e.Manual {
			if len(by) > 0 {
				t.Errorf("%s is a manual check, but %v cover it", e.ID, by)
			}
			continue
		}
		if len(by) == 0 {
			t.Errorf("%s has no scenario", e.ID)
		}
		if row := "| " + e.ID + " | " + strings.Join(by, ", ") + " |"; !strings.Contains(table, row) {
			t.Errorf("the coverage table has no row %q", row)
		}
	}
}

// The table "Not applicable" of the document against Entry.Applicable.
func TestNotApplicableMatchesDocument(t *testing.T) {
	sec := section(doc(t, "scenarios.md"), "\n## Not applicable", "\n## Requests")
	rows := map[string][]string{}
	for _, l := range strings.Split(sec, "\n") {
		if c := strings.Split(l, "|"); len(c) == 4 {
			k := strings.TrimSpace(c[1])
			rows[k] = append(rows[k], entryID.FindAllString(c[2], -1)...)
		}
	}
	rows["Neither"] = append(rows["Neither"], append(rows["No D-1"], rows["No D-2"]...)...)
	all := Declarations{General: true, PHR: true, RememberDevice: true}
	for name, d := range map[string]Declarations{
		"No D-1": {PHR: true, RememberDevice: true}, "No D-2": {General: true, RememberDevice: true},
		"Neither": {RememberDevice: true}, "No D-3": {General: true, PHR: true},
	} {
		if len(rows[name]) == 0 {
			t.Fatalf("no row %q", name)
		}
		for _, e := range Catalogue {
			if !e.Applicable(all) {
				t.Errorf("%s is never applicable", e.ID)
			}
			if inDoc := slices.Contains(rows[name], e.ID); inDoc == e.Applicable(d) {
				t.Errorf("%s: %s: not applicable is %v in the document", name, e.ID, inDoc)
			}
		}
	}
}

// “Applies to” of every entry against Entry.Applicable. Those without it apply always, or are in the table of scenarios.md.
func TestAppliesToMatchesRequirements(t *testing.T) {
	const prefix = "IdPs that offer "
	kinds := map[string]func(Declarations) bool{"MFA, General or Phishing-Resistant": anyMFA, "General MFA": general, "Phishing-Resistant MFA": phr}
	for _, block := range strings.Split(doc(t, "requirements.md"), "\n#### ")[1:] {
		e := entry(entryID.FindString(block))
		if e == nil {
			continue
		}
		text, _, _ := strings.Cut(field(block, "Applies to"), ";")
		want := kinds[strings.TrimPrefix(text, prefix)]
		if text == "" {
			if !e.Manual {
				continue
			}
			want = func(Declarations) bool { return true }
		}
		if want == nil {
			t.Errorf("%s: applies to %q", e.ID, text)
			continue
		}
		for _, d := range []Declarations{{}, {General: true}, {PHR: true}, {General: true, PHR: true}} {
			if e.Applicable(d) != want(d) {
				t.Errorf("%s with %+v: applicable is %v, but it applies to %q", e.ID, d, e.Applicable(d), text)
			}
		}
	}
}

func TestIdentifiersMatchDocument(t *testing.T) {
	sec := section(doc(t, "scenarios.md"), "\n## Requests", "\n## Clocks")
	for r, id := range map[Request]string{General: GeneralID, PHR: PHRID, UnknownKind: UnknownID} {
		if !strings.Contains(sec, "| `"+string(r)+"` | `"+id+"`") {
			t.Errorf("request %s with %s is not in the document", r, id)
		}
	}
}
