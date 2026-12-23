package server

import (
	"encoding/json"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/suite"
)

func said(r suite.Reply, note string) suite.CheckAnswer {
	return suite.CheckAnswer{Reply: r, Note: note, At: time.Date(2026, 1, 2, 10, 0, 0, 0, time.UTC)}
}

func panel(t *testing.T, page, id string) string {
	t.Helper()
	_, rest, ok := strings.Cut(page, `<section data-panel id="`+id+`"`)
	if !ok {
		t.Fatalf("no tab %s", id)
	}
	rest, _, _ = strings.Cut(rest, "<section data-panel")
	return rest
}

func checkRow(t *testing.T, page, id string) string {
	t.Helper()
	_, rest, ok := strings.Cut(panel(t, page, "manual"), `<li class="row check" id="`+id+`"`)
	if !ok {
		t.Fatalf("%s is not among the manual checks", id)
	}
	rest, _, _ = strings.Cut(rest, `<li class="row check"`)
	return rest
}

func words(page string) string { return strings.Join(strings.Fields(visible(page)), " ") }

// Every check has its guidance, and it is short.
func TestGuidanceOfEveryCheck(t *testing.T) {
	seen := map[string]int{}
	for _, g := range checkGroups {
		if g.Title == "" || g.Who == "" || len(g.Checks) == 0 {
			t.Errorf("%+v", g)
		}
		for _, c := range g.Checks {
			seen[c.ID]++
			if suite.Question(c.ID) == "" {
				if c.Says == "" || c.Wrong == "" {
					t.Errorf("%s is derived: %+v", c.ID, c)
				}
				continue
			}
			if c.Profile == "" || len(c.Steps) == 0 || c.Yes == "" || c.No == "" || c.Seen == "" || (c.Wrong == "") != (c.ID == "R-3.2-a") {
				t.Errorf("%s lacks something: %+v", c.ID, c)
			}
			text := strings.Join(append(slices.Clone(c.Steps), suite.Question(c.ID), c.Profile, c.Yes, c.No, c.Advice, c.Seen), " ")
			if n := len(strings.Fields(text)); n > 190 {
				t.Errorf("%s has %d words", c.ID, n)
			}
		}
	}
	for _, e := range suite.Catalogue {
		if want := map[bool]int{true: 1}[e.Manual]; seen[e.ID] != want {
			t.Errorf("%s: %d times", e.ID, seen[e.ID])
		}
	}
	if len(checkGroups) != 6 {
		t.Errorf("%d groups", len(checkGroups))
	}
}

func TestChecksTab(t *testing.T) {
	r := badReport()
	r.Declare(map[string]suite.CheckAnswer{
		"R-3.1-a": said(suite.ReplyYes, ""), "R-3.2-a": said(suite.ReplyNo, "in person"), "R-3.2-b": said(suite.ReplyNo, "the code goes to the <b>mailbox</b>"),
		"R-4.1-b": said(suite.ReplyYes, ""), "R-4.2.5-b": said(suite.ReplyNo, "only the password"), "R-3.2-d": said(suite.ReplyUnknown, ""),
	})
	page := rendered(t, r)
	if !strings.Contains(page, "Manual checks <small>6 of 13</small>") {
		t.Error("no progress in the tab")
	}
	tab := panel(t, page, "manual")
	if n := strings.Count(tab, `<h3 class="group"`); n != 6 {
		t.Errorf("%d groups", n)
	}
	for id, want := range map[string]string{
		"R-3.1-a": "declared yes", "R-3.2-a": "declared no, for information", "R-3.2-b": "declared no", "R-4.2.5-b": "declared no, a recommendation",
		"R-3.2-d": "declared not known", "R-3.2-c": "not answered", "R-3.4-a": "follows: no", "R-3.5-c": "follows: open",
	} {
		row := checkRow(t, page, id)
		summary, _, _ := strings.Cut(row, "</summary>")
		if text := words("<li" + summary); !strings.Contains(text, want) {
			t.Errorf("%s: %q, want %q", id, text, want)
		}
		if regexp.MustCompile(`class="o (not-)?met"|verified`).MatchString(row) {
			t.Errorf("%s looks like a result", id)
		}
	}
	if row := checkRow(t, page, "R-3.2-b"); !strings.Contains(row, "&lt;b&gt;mailbox&lt;/b&gt;") || strings.Contains(row, "<b>mailbox") || !strings.Contains(words("<li"+row), "Declared by the operator") || !strings.Contains(row, "2026-01-02 10:00:00 UTC") {
		t.Errorf("%s", row)
	}
	row := checkRow(t, page, "R-4.1-b")
	summary, body, _ := strings.Cut(row, "</summary>")
	if !strings.Contains(summary, "the scenarios show otherwise") || !strings.Contains(body, `<a href="#S-04">S-04</a>`) {
		t.Errorf("the contradiction is not next to the answer: %s", row)
	}
	if strings.Contains(checkRow(t, page, "R-3.2-b"), "show otherwise") {
		t.Error("nothing contradicts it")
	}
	for _, in := range []string{"R-3.1-a", "R-3.2-b", "R-3.2-c", "R-3.2-d", "R-4.2.4.1-a"} {
		if !strings.Contains(checkRow(t, page, "R-3.4-a"), `href="#`+in+`"`) {
			t.Errorf("R-3.4-a does not say that it follows from %s", in)
		}
	}
	if strings.Contains(tab, "<form") || strings.Contains(tab, "<textarea") || strings.Contains(tab, "<input") {
		t.Error("the file can be answered")
	}
}

func TestDeclaredNoNeedsAttention(t *testing.T) {
	r := badReport()
	before := newReportView(r).Headline
	r.Declare(map[string]suite.CheckAnswer{"R-3.2-b": said(suite.ReplyNo, "the code goes to the <b>mailbox</b>"), "R-4.2.5-b": said(suite.ReplyNo, "only the password"),
		"R-4.1-b": said(suite.ReplyYes, ""), "R-3.2-a": said(suite.ReplyNo, "in person")})
	v := newReportView(r)
	if v.Headline != before {
		t.Errorf("the overall result changed: %+v", v.Headline)
	}
	summary := panel(t, rendered(t, r), "summary")
	attention, _, _ := strings.Cut(summary[strings.Index(summary, `<section class="attention"`):], "</section>")
	if i := strings.Index(summary, `<section class="attention"`); i < 0 || i > strings.Index(summary, "<h2>Problems") {
		t.Fatal("it is not near the top")
	}
	text := words(attention)
	for _, want := range []string{"Declared by the operator", "One factor can give access to the other", "the code goes to the <b>mailbox</b>", "R-3.2-b"} {
		if !strings.Contains(text, want) {
			t.Errorf("%q is missing in %q", want, text)
		}
	}
	if strings.Contains(attention, "R-4.2.5-b") || strings.Contains(attention, "R-3.2-a") || strings.Contains(attention, "<b>mailbox") {
		t.Errorf("%s", attention)
	}
	rest := words(summary)
	for _, want := range []string{"Manual checks, declared by the operator:", "declared no 1", "declared no, a recommendation 1", "declared yes 1", "declared, for information 1", "not answered 9",
		"Recommendations not followed, as declared", "The scenarios show otherwise"} {
		if !strings.Contains(rest, want) {
			t.Errorf("%q is missing in %q", want, rest)
		}
	}
	if strings.Contains(rendered(t, badReport()), `<section class="attention"`) {
		t.Error("attention to nothing")
	}
}

func TestWhatFollows(t *testing.T) {
	const elsewhere = "a way in that is not taken for phishing-resistant"
	for _, tt := range []struct {
		no            string
		general, phr  string
		follows, note bool // R-3.5-c in the summary, and the sentence in its row
	}{
		{"R-3.2-b", "follows: no", "follows: open", false, true},
		{"R-3.5-a", "follows: open", "follows: no", true, false},
	} {
		r := badReport()
		r.Declare(map[string]suite.CheckAnswer{tt.no: said(suite.ReplyNo, "why")})
		page := rendered(t, r)
		general, phr := words("<li"+checkRow(t, page, "R-3.4-a")), words("<li"+checkRow(t, page, "R-3.5-c"))
		if !strings.Contains(general, tt.general) || !strings.Contains(phr, tt.phr) {
			t.Errorf("no to %s: %q, %q", tt.no, general, phr)
		}
		if strings.Contains(phr, elsewhere) != tt.note || strings.Contains(general, elsewhere) {
			t.Errorf("no to %s: %q", tt.no, phr)
		}
		_, line, _ := strings.Cut(panel(t, page, "summary"), "It follows: ")
		line, _, _ = strings.Cut(line, "</p>")
		if strings.Contains(line, "R-3.5-c") != tt.follows || strings.Contains(line, "R-3.4-a") == tt.follows {
			t.Errorf("no to %s: it follows %s", tt.no, line)
		}
	}
}

func TestNoChecksWithoutMFA(t *testing.T) {
	page := rendered(t, judged(suite.Declarations{}))
	if tab := panel(t, page, "manual"); strings.Contains(tab, `class="row`) || !strings.Contains(tab, "None applies") || !strings.Contains(page, "Manual checks <small>0</small>") {
		t.Errorf("%s", tab)
	}
	if tab := panel(t, rendered(t, judged(suite.Declarations{General: true})), "manual"); strings.Contains(tab, "The phishing-resistant factor") || strings.Contains(tab, "R-3.5-c") {
		t.Error("it asks about Phishing-Resistant MFA")
	}
}

func (c *client) openReport() string {
	c.t.Helper()
	var s struct {
		ID string `json:"id"`
	}
	if code := c.json(http.MethodPost, "/api/reports", nil, &s); code != http.StatusCreated {
		c.t.Fatal(code)
	}
	return s.ID
}

func (c *client) entry(id string) suite.EntryReport {
	c.t.Helper()
	var r suite.Report
	c.json(http.MethodGet, "/api/report", nil, &r)
	return r.Entries[slices.IndexFunc(r.Entries, func(e suite.EntryReport) bool { return e.ID == id })]
}

func TestAnswerAManualCheck(t *testing.T) {
	c := setup(t)
	id := c.openReport()
	_, page, _ := c.do(http.MethodGet, "/report", "", "")
	row := checkRow(t, page, "R-3.1-a")
	for _, want := range []string{`<form class="answer" method="post" action="/checks/R-3.1-a"`, `name="report" value="` + id + `"`, `<textarea`, `maxlength="1000"`, "Do not write names of people"} {
		if !strings.Contains(row, want) {
			t.Errorf("%q is missing in %s", want, row)
		}
	}
	if strings.Contains(checkRow(t, page, "R-3.4-a"), "<form") {
		t.Error("a definition is asked")
	}
	const note = `</textarea><script>alert(1)</script> "email"`
	code, body, h := c.post("/checks/R-3.1-a", url.Values{"report": {id}, "answer": {"no"}, "note": {note}}, "Sec-Fetch-Site", "same-origin")
	if code != http.StatusSeeOther || h.Get("Location") != "/report#R-3.1-a" {
		t.Fatalf("%d %s %s", code, h.Get("Location"), body)
	}
	c.reboot()
	if code := c.json(http.MethodPost, "/api/reports/"+id+"/continue", nil, nil); code != http.StatusOK {
		t.Fatal(code)
	}
	for _, path := range []string{"/report", "/report.html"} {
		_, page, _ = c.do(http.MethodGet, path, "", "")
		if strings.Contains(page, "<script>alert(1)") || !strings.Contains(html.UnescapeString(page), note) {
			t.Errorf("%s: the note is not text", path)
		}
		scriptsOf(t, page)
	}
	if strings.Contains(panel(t, page, "manual"), "<form") {
		t.Error("the download can be answered")
	}
	_, page, _ = c.do(http.MethodGet, "/report", "", "")
	if row := checkRow(t, page, "R-3.1-a"); !regexp.MustCompile(`value="no"[^>]* checked`).MatchString(row) || !strings.Contains(row, "Clear") {
		t.Errorf("the form does not start from the answer: %s", row)
	}
	_, file, _ := c.do(http.MethodGet, "/report.json", "", "")
	var saved suite.Report
	if err := json.Unmarshal([]byte(file), &saved); err != nil {
		t.Fatal(err)
	}
	if saved.HasNotMet || saved.Declared[suite.DeclaredNo] != 1 {
		t.Errorf("%v", saved.Declared)
	}
	if e := c.entry("R-3.1-a"); e.Outcome != suite.Manual || e.Declared == nil || e.Declared.Note != note {
		t.Errorf("%+v", e)
	}
	if code, _, _ := c.post("/checks/R-3.1-a", url.Values{"report": {id}, "answer": {"no"}, "note": {note}, "clear": {"1"}}); code != http.StatusSeeOther {
		t.Error(code)
	}
	if e := c.entry("R-3.1-a"); e.Declared != nil {
		t.Errorf("%+v", e.Declared)
	}
}

func TestManualChecksByTheAPI(t *testing.T) {
	c := setup(t)
	if code := c.json(http.MethodPost, "/api/checks/R-3.1-a", map[string]string{"answer": "yes"}, nil); code != http.StatusConflict {
		t.Errorf("no report is open: %d", code)
	}
	c.openReport()
	for _, tt := range []struct {
		method, id string
		in         any
		want       int
	}{
		{http.MethodPost, "R-3.1-a", map[string]string{"answer": "yes"}, http.StatusNoContent},
		{http.MethodPost, "R-3.2-b", map[string]string{"answer": "no", "note": "email"}, http.StatusNoContent},
		{http.MethodPost, "R-3.2-c", map[string]string{"answer": "no"}, http.StatusBadRequest},
		{http.MethodPost, "R-3.2-c", map[string]string{"answer": "met"}, http.StatusBadRequest},
		{http.MethodPost, "R-3.2-c", map[string]string{"answer": "yes", "note": strings.Repeat("a", suite.MaxNote+1)}, http.StatusBadRequest},
		{http.MethodPost, "R-3.2-c", map[string]string{"answer": "yes", "at": "2020-01-01T00:00:00Z"}, http.StatusBadRequest},
		{http.MethodPost, "R-3.2-c", map[string]string{"answer": "yes", "note": strings.Repeat("a", maxBody)}, http.StatusBadRequest},
		{http.MethodPost, "R-3.4-a", map[string]string{"answer": "yes"}, http.StatusNotFound},
		{http.MethodDelete, "R-3.1-a", nil, http.StatusNoContent},
		{http.MethodDelete, "R-3.4-a", nil, http.StatusNotFound},
	} {
		if code := c.json(tt.method, "/api/checks/"+tt.id, tt.in, nil); code != tt.want {
			t.Errorf("%s %s %.60v: %d", tt.method, tt.id, tt.in, code)
		}
	}
	if e := c.entry("R-3.2-c"); e.Declared != nil {
		t.Errorf("%+v", e.Declared)
	}
	if a, b := c.entry("R-3.1-a").Declared, c.entry("R-3.2-b").Declared; a != nil || b == nil || b.Reply != suite.ReplyNo {
		t.Errorf("%+v %+v", a, b)
	}
}

// The same protections as the rest of what changes the report.
func TestManualChecksAreProtected(t *testing.T) {
	c := setup(t)
	old := c.openReport()
	id := c.openReport()
	evil := []string{"Origin", "https://evil.example.org", "Sec-Fetch-Site", "cross-site"}
	yes := url.Values{"report": {id}, "answer": {"yes"}}
	if code, _, _ := c.post("/checks/R-3.1-a", yes, evil...); code != http.StatusForbidden {
		t.Errorf("cross-site form: %d", code)
	}
	for _, method := range []string{http.MethodPost, http.MethodDelete} {
		if code, _, _ := c.do(method, "/api/checks/R-3.1-a", "text/plain", `{"answer":"yes"}`, evil...); code != http.StatusForbidden {
			t.Errorf("cross-site %s: %d", method, code)
		}
	}
	if code, _, _ := c.post("/checks/R-3.1-a", yes, "Host", "evil.example.org"); code != http.StatusMisdirectedRequest {
		t.Errorf("another host: %d", code)
	}
	if code, _, _ := c.do(http.MethodGet, "/checks/R-3.1-a", "", ""); code != http.StatusMethodNotAllowed {
		t.Errorf("GET: %d", code)
	}
	if code, _, _ := c.post("/checks/R-3.1-a", url.Values{"report": {old}, "answer": {"yes"}}); code != http.StatusConflict {
		t.Errorf("an answer for another report: %d", code)
	}
	if code, _, _ := c.post("/checks/R-3.1-a", url.Values{"answer": {"yes"}}); code != http.StatusConflict {
		t.Errorf("an answer for no report: %d", code)
	}
	code, body, _ := c.post("/checks/R-3.1-a", url.Values{"report": {id}, "answer": {"no"}})
	if code != http.StatusBadRequest || !strings.Contains(body, "needs a note") || !strings.Contains(body, `href="/report#R-3.1-a"`) {
		t.Errorf("%d %s", code, body)
	}
	if e := c.entry("R-3.1-a"); e.Declared != nil {
		t.Errorf("%+v", e.Declared)
	}
}
