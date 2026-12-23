package server

import (
	"crypto/sha256"
	"encoding/base64"
	"html"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/suite"
)

// reportOf makes a report with one entry per outcome.
func reportOf(outcomes ...suite.Outcome) *suite.Report {
	r := &suite.Report{Summary: map[suite.Outcome]int{}}
	for i, o := range outcomes {
		r.Entries = append(r.Entries, suite.EntryReport{ID: "R-" + string(rune('a'+i)), Level: suite.Must, Outcome: o})
		r.Summary[o]++
	}
	r.HasNotMet = r.Summary[suite.NotMet] > 0
	return r
}

func TestHeadline(t *testing.T) {
	for _, c := range []struct {
		name     string
		outcomes []suite.Outcome
		warnings []string
		tone     suite.Outcome
		title    string
		detail   string
	}{
		{"all met", []suite.Outcome{suite.Met, suite.Met}, nil, suite.Met, "No breach found in what was judged", ""},
		{"manual and not applicable count for nothing", []suite.Outcome{suite.Met, suite.Manual, suite.NotApplicable}, nil, suite.Met, "No breach found in what was judged", "1 manual check"},
		{"one breach", []suite.Outcome{suite.Met, suite.NotMet}, nil, suite.NotMet, "1 requirement is not met", ""},
		{"breaches come first", []suite.Outcome{suite.NotMet, suite.NotMet, suite.Departs, suite.NotJudged}, nil, suite.NotMet, "2 requirements are not met", "1 of 4 requirements is not judged"},
		{"departure", []suite.Outcome{suite.Met, suite.Departs}, nil, suite.Departs, "1 recommendation is not followed", "No breach of a requirement"},
		{"half done", []suite.Outcome{suite.Met, suite.NotJudged, suite.NotJudged, suite.Manual}, nil, suite.NotJudged, "Incomplete: 2 of 3 requirements are not judged", "No breach found in what was judged"},
		{"not judged beats permissive", []suite.Outcome{suite.Permissive, suite.NotJudged}, nil, suite.NotJudged, "Incomplete: 1 of 2 requirements is not judged", "permissive reading of A-1"},
		{"permissive", []suite.Outcome{suite.Met, suite.Permissive}, nil, suite.Permissive, "No breach found, under the permissive reading of A-1", ""},
		{"wrong declarations", []suite.Outcome{suite.Met}, []string{"S-18: D-3 did not hold"}, suite.Departs, "No breach found, but the declarations do not match the answers", ""},
		{"empty", nil, nil, suite.NotJudged, "Nothing is judged", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := reportOf(c.outcomes...)
			r.Warnings = c.warnings
			h := newReportView(r).Headline
			if h.Tone != c.tone || h.Title != c.title || !strings.Contains(strings.Join(h.Details, "\n"), c.detail) {
				t.Errorf("%+v", h)
			}
		})
	}
}

func TestHeadlineIsHonest(t *testing.T) {
	all := []suite.Outcome{suite.Met, suite.NotMet, suite.Departs, suite.Permissive, suite.NotApplicable, suite.Manual, suite.Recorded, suite.NotJudged}
	for mix := range 1 << len(all) {
		var os []suite.Outcome
		for i, o := range all {
			if mix&(1<<i) != 0 {
				os = append(os, o)
			}
		}
		h := newReportView(reportOf(os...)).Headline
		bad := slices.ContainsFunc(os, func(o suite.Outcome) bool {
			return o == suite.NotMet || o == suite.Departs || o == suite.Permissive || o == suite.NotJudged
		})
		if h.Tone == suite.Met && bad {
			t.Errorf("%v is green", os)
		}
		text := strings.ToLower(h.Title + strings.Join(h.Details, " "))
		if strings.Contains(text, "certified") || strings.Contains(text, "passed") {
			t.Errorf("%v: %s", os, text)
		}
	}
}

func TestHeadlineCountsUnsigned(t *testing.T) {
	r := reportOf(suite.Met, suite.Met)
	r.Entries[0].Verdicts = []suite.Verdict{{Outcome: suite.Met, Unsigned: true}}
	if h := newReportView(r).Headline; !strings.Contains(strings.Join(h.Details, "\n"), "1 result rests on an unsigned message") {
		t.Errorf("%+v", h)
	}
}

func TestGroups(t *testing.T) {
	r := reportOf(suite.Met, suite.Manual, suite.NotJudged, suite.NotMet, suite.Met, suite.Departs, suite.NotApplicable, suite.Recorded, suite.Permissive, suite.NotMet)
	v := newReportView(r)
	var got []string
	for _, g := range v.Groups {
		s := string(g.Outcome) + ":"
		for _, e := range g.Entries {
			s += " " + e.ID
			if open := g.Outcome == suite.NotMet || g.Outcome == suite.Departs; e.Open != open {
				t.Errorf("%s open: %v", e.ID, e.Open)
			}
		}
		if g.Meaning == "" {
			t.Errorf("%s is not explained", g.Outcome)
		}
		got = append(got, s)
	}
	want := []string{"not met: R-d R-j", "departs from a recommendation: R-f", "not judged: R-c", "conforms under the permissive reading of A-1: R-i", "met: R-a R-e", "recorded: R-h", "not applicable: R-g"}
	if !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
	if len(v.Manual.Entries) != 1 || v.Manual.Entries[0].ID != "R-b" {
		t.Errorf("manual: %+v", v.Manual)
	}
	if v.Groups[0].Entries[1].Index != 9 {
		t.Error("the order of the profile is lost")
	}
	bar := 0
	for _, g := range v.Bar() {
		bar += len(g.Entries)
	}
	if bar != 8 {
		t.Errorf("the bar has %d entries: manual and not applicable are no result", bar)
	}
	if n := len(v.Counts()); n != 8 {
		t.Errorf("%d counters", n)
	}
}

func TestVerdictsWorstFirst(t *testing.T) {
	r := reportOf(suite.NotMet)
	r.Entries[0].Verdicts = []suite.Verdict{{Scenario: "S-03", Outcome: suite.Met}, {Scenario: "S-05", Outcome: suite.NotJudged}, {Scenario: "S-09", Outcome: suite.NotMet}, {Scenario: "S-10", Outcome: suite.Met}}
	var got []string
	for _, v := range newReportView(r).Groups[0].Entries[0].Verdicts {
		got = append(got, v.Scenario)
	}
	if !slices.Equal(got, []string{"S-09", "S-05", "S-03", "S-10"}) {
		t.Error(got)
	}
	if r.Entries[0].Verdicts[0].Scenario != "S-03" {
		t.Error("the report itself was reordered")
	}
}

func TestScenarioOutcomes(t *testing.T) {
	r := reportOf()
	r.Scenarios = []suite.ScenarioReport{{ID: "S-03", Verdicts: []suite.Verdict{{Outcome: suite.Met}, {Outcome: suite.NotMet}, {Outcome: suite.Met}}, NotJudged: []string{"why"}}}
	s := newReportView(r).Scenarios[0]
	if s.Verdicts[0].Outcome != suite.NotMet || r.Scenarios[0].Verdicts[0].Outcome != suite.Met {
		t.Errorf("not sorted, or the report itself was: %+v", s.Verdicts)
	}
	got := s.Outcomes
	if !slices.Equal(got, []tally{{suite.NotMet, 1}, {suite.NotJudged, 1}, {suite.Met, 2}}) {
		t.Errorf("%+v", got)
	}
}

func TestTimeline(t *testing.T) {
	sent := time.Date(2026, 1, 2, 10, 0, 0, 400e6, time.UTC)
	at := func(d time.Duration) *time.Time { i := sent.Truncate(time.Second).Add(d); return &i }
	st := func(raw string, i *time.Time) suite.Statement { return suite.Statement{AuthnInstant: raw, Instant: i} }
	for _, c := range []struct {
		name       string
		statements []suite.Statement
		want       []string
	}{
		{"new login", []suite.Statement{st("raw", at(5*time.Second))}, []string{"Request sent 0s", "AuthnInstant +5s", "Response received +8s"}},
		{"reused session", []suite.Statement{st("raw", at(-130*time.Second))}, []string{"AuthnInstant −2m10s", "Request sent 0s", "Response received +8s"}},
		{"same second", []suite.Statement{st("raw", at(0))}, []string{"Request sent 0s", "AuthnInstant 0s", "Response received +8s"}},
		{"repeated", []suite.Statement{st("raw", at(0)), st("raw", at(0))}, []string{"Request sent 0s", "AuthnInstant 0s", "Response received +8s"}},
		{"unreadable", []suite.Statement{st("yesterday", nil)}, []string{"Request sent 0s", "Response received +8s", "AuthnInstant unreadable"}},
		{"absent", []suite.Statement{st("", nil)}, []string{"Request sent 0s", "Response received +8s", "AuthnInstant absent"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			x := &suite.Exchange{Sent: sent, Received: sent.Add(8 * time.Second), Response: &suite.Observation{Statements: c.statements}}
			var got []string
			for _, m := range timeline(x) {
				got = append(got, m.Label+" "+m.Offset)
				if m.Label == "AuthnInstant" && m.Text != c.statements[0].AuthnInstant {
					t.Errorf("not as received: %q", m.Text)
				}
			}
			if !slices.Equal(got, c.want) {
				t.Errorf("%q", got)
			}
		})
	}
	if got := timeline(&suite.Exchange{Sent: sent}); len(got) != 1 {
		t.Errorf("without a response: %+v", got)
	}
}

var (
	scriptTag = regexp.MustCompile(`(?s)<script>(.*?)</script>`)
	metaCSP   = regexp.MustCompile(`<meta http-equiv="Content-Security-Policy" content="([^"]*)">`)
)

// scriptsOf returns what the page runs. Any script that is not a plain <script> fails.
func scriptsOf(t *testing.T, page string) (out []string) {
	t.Helper()
	for _, m := range scriptTag.FindAllStringSubmatch(page, -1) {
		out = append(out, m[1])
	}
	if strings.Count(strings.ToLower(page), "<script") != len(out) {
		t.Errorf("%d scripts are not ours", strings.Count(page, "<script")-len(out))
	}
	return out
}

func TestOnlyOurScriptsAreAllowed(t *testing.T) {
	c := setup(t)
	c.post("/reports", nil)
	var file strings.Builder
	if err := WriteReport(&file, reportOf(suite.NotMet)); err != nil {
		t.Fatal(err)
	}
	type page struct {
		body, header string
		scripts      []string
		live, meta   bool
	}
	get := func(path string) (string, string) {
		_, body, h := c.do(http.MethodGet, path, "", "")
		return body, h.Get("Content-Security-Policy")
	}
	pages := map[string]page{"saved": {file.String(), "", []string{reportJS}, false, true}}
	for path, p := range map[string]page{
		"/":               {scripts: []string{liveJS}, live: true},
		"/scenarios/S-03": {scripts: []string{liveJS}, live: true},
		"/report":         {scripts: []string{reportJS, liveJS}, live: true, meta: true},
		"/report.html":    {scripts: []string{reportJS}, meta: true},
	} {
		p.body, p.header = get(path)
		pages[path] = p
	}
	c.reboot()
	closed := page{scripts: []string{liveJS}, live: true}
	closed.body, closed.header = get("/report")
	pages["/report, closed"] = closed

	for name, p := range pages {
		if !slices.Equal(scriptsOf(t, p.body), p.scripts) {
			t.Errorf("%s: other scripts, or rewritten", name)
		}
		src := "; script-src"
		for _, js := range p.scripts {
			sum := sha256.Sum256([]byte(js))
			src += " 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
		}
		policies := []string{}
		if name != "saved" && name != "/report.html" { // a download is not a page of the suite
			policies = append(policies, p.header)
		}
		meta := metaCSP.FindStringSubmatchIndex(p.body)
		if (meta != nil) != p.meta || meta != nil && meta[0] > strings.Index(p.body, "<style") {
			t.Fatalf("%s: policy in the page: %v", name, meta)
		}
		if meta != nil {
			policies = append(policies, html.UnescapeString(p.body[meta[2]:meta[3]]))
		}
		for _, policy := range policies {
			if !strings.Contains(policy, src+"; ") || !strings.HasPrefix(policy, "default-src 'none'; ") || strings.Contains(policy, "connect-src 'self'") != p.live {
				t.Errorf("%s: %s", name, policy)
			}
		}
	}
	if _, policy := get("/scenarios/none"); strings.Contains(policy, "script-src") {
		t.Error("a page without a script allows one")
	}
}

func TestReportIsOneFile(t *testing.T) {
	var b strings.Builder
	if err := WriteReport(&b, reportOf(suite.Met, suite.NotMet, suite.NotJudged)); err != nil {
		t.Fatal(err)
	}
	for _, re := range []string{`<link`, `<img`, `<iframe`, `\ssrc=`, `href="[^#]`, `@import`, `url\(`, `\son[a-z]+=`} {
		if m := regexp.MustCompile(re).FindString(b.String()); m != "" {
			t.Errorf("the report depends on something else: %q", m)
		}
	}
}

func TestScriptsNeverBuildHTML(t *testing.T) {
	bad := []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "createContextualFragment", "setHTML", "eval(", "Function(", "createElement", "</script", "<!--"}
	for name, js := range map[string]string{"report": reportJS, "live": liveJS} {
		for _, b := range bad {
			if strings.Contains(js, b) {
				t.Errorf("%s in the script %s", b, name)
			}
		}
	}
	if strings.Contains(reportJS, "DOMParser") || strings.Contains(reportJS, "fetch(") {
		t.Error("the script of the saved report asks for something")
	}
	if strings.Count(liveJS, "fetch(") != strings.Count(liveJS, "fetch(location.href,") || strings.Count(liveJS, "EventSource(") != strings.Count(liveJS, `EventSource("/events")`) {
		t.Error("the script asks for something other than the page itself")
	}
}

// Without JS nothing is hidden for good: every control that needs it is hidden instead.
func TestReportWithoutJS(t *testing.T) {
	r := reportOf(suite.NotMet, suite.Met, suite.Manual)
	r.Entries[0].Verdicts = []suite.Verdict{{Entry: "R-a", Scenario: "S-03", Outcome: suite.NotMet, Reason: "wrong answer"}}
	r.Scenarios = []suite.ScenarioReport{{ID: "S-03", Attempts: 1, Exchanges: []*suite.Exchange{{Sent: time.Now(), RequestXML: "<a/>"}}}}
	var b strings.Builder
	if err := WriteReport(&b, r); err != nil {
		t.Fatal(err)
	}
	page := scriptTag.ReplaceAllString(b.String(), "")
	for _, m := range regexp.MustCompile(`<button[^>]*>|<form[^>]*>`).FindAllString(page[:strings.Index(page, "<form")]+page[strings.Index(page, "</form>"):], -1) {
		if !strings.Contains(m, " hidden") {
			t.Errorf("shown, but it needs JS: %s", m)
		}
	}
	if !regexp.MustCompile(`<form[^>]* hidden`).MatchString(page) {
		t.Error("the filters are shown, but they need JS")
	}
	for _, id := range []string{`href="#S-03"`, `id="S-03"`, `href="#not-met"`, `id="not-met"`, "wrong answer"} {
		if !strings.Contains(page, id) {
			t.Errorf("%s is missing", id)
		}
	}
}

func TestEvidenceIsExact(t *testing.T) {
	const raw = "\n<a b=\"1\">\r\n\t<c>&amp; +'</c>\n\n</a>\n"
	r := reportOf()
	r.Scenarios = []suite.ScenarioReport{{ID: "S-03", Exchanges: []*suite.Exchange{{Sent: time.Now(), RequestXML: "<r/>", Response: &suite.Observation{Raw: raw}}}}}
	var b strings.Builder
	if err := WriteReport(&b, r); err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)<pre[^>]*>\n(.*?)</pre>`).FindAllStringSubmatch(b.String(), -1) // a browser drops the first line break
	if len(m) != 2 || strings.Contains(m[1][1], "\r") || html.UnescapeString(m[1][1]) != raw {
		t.Errorf("%q", m)
	}
}

func TestRefusedResponseIsShown(t *testing.T) {
	r := reportOf()
	r.Scenarios = []suite.ScenarioReport{{ID: "S-03", Exchanges: []*suite.Exchange{{Sent: time.Now(), Response: &suite.Observation{Refusal: "wrong audience"}}}}}
	var b strings.Builder
	if err := WriteReport(&b, r); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "wrong audience") {
		t.Error("a refusal is not explained")
	}
}
