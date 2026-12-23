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
		if isFailure(o) {
			v := suite.Verdict{Entry: r.Entries[i].ID, Scenario: "S-03", Outcome: o, Reason: r.Entries[i].ID}
			r.Entries[i].Verdicts = append(r.Entries[i].Verdicts, v)
			r.Scenarios = append(r.Scenarios, suite.ScenarioReport{ID: "S-" + v.Entry, Verdicts: []suite.Verdict{v}})
		}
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
	}{
		{"all met", []suite.Outcome{suite.Met, suite.Met}, nil, suite.Met, "No problem found in what was judged"},
		{"manual and not applicable count for nothing", []suite.Outcome{suite.Met, suite.Manual, suite.NotApplicable}, nil, suite.Met, "No problem found in what was judged"},
		{"not met", []suite.Outcome{suite.Met, suite.NotMet, suite.Departs}, nil, suite.NotMet, "The IdP does not meet the profile"},
		{"not met, half done", []suite.Outcome{suite.NotMet, suite.NotJudged}, nil, suite.NotMet, "The IdP does not meet the profile, and the test is incomplete"},
		{"recommendation", []suite.Outcome{suite.Met, suite.Departs}, nil, suite.Departs, "The IdP does not follow every recommendation"},
		{"recommendation, half done", []suite.Outcome{suite.NotJudged, suite.Departs}, nil, suite.Departs, "The IdP does not follow every recommendation, and the test is incomplete"},
		{"half done", []suite.Outcome{suite.Met, suite.NotJudged, suite.NotJudged, suite.Manual}, nil, suite.NotJudged, "Incomplete: no problem found so far"},
		{"wrong declarations", []suite.Outcome{suite.Met}, []string{"S-18: D-3 did not hold"}, suite.Departs, "No problem found, but the declarations do not match the answers"},
		{"empty", nil, nil, suite.NotJudged, "Nothing is judged yet"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := reportOf(c.outcomes...)
			r.Warnings = c.warnings
			h := newReportView(r).Headline
			if h.Tone != c.tone || h.Title != c.title {
				t.Errorf("%+v", h)
			}
		})
	}
}

func TestHeadlineIsHonest(t *testing.T) {
	all := []suite.Outcome{suite.Met, suite.NotMet, suite.Departs, suite.NotApplicable, suite.Manual, suite.Recorded, suite.NotJudged}
	for mix := range 1 << len(all) {
		var os []suite.Outcome
		for i, o := range all {
			if mix&(1<<i) != 0 {
				os = append(os, o)
			}
		}
		h := newReportView(reportOf(os...)).Headline
		bad := slices.ContainsFunc(os, func(o suite.Outcome) bool {
			return o == suite.NotMet || o == suite.Departs || o == suite.NotJudged
		})
		if h.Tone == suite.Met && bad {
			t.Errorf("%v is green", os)
		}
		text := strings.ToLower(h.Title)
		if strings.Contains(text, "certified") || strings.Contains(text, "passed") {
			t.Errorf("%v: %s", os, text)
		}
	}
}

func TestUnsignedResultsAreCounted(t *testing.T) {
	r := reportOf(suite.Met, suite.Met)
	r.Entries[0].Verdicts = []suite.Verdict{{Outcome: suite.Met, Unsigned: true}}
	if n := newReportView(r).Unsigned; n != 1 {
		t.Errorf("%d", n)
	}
	if page := visible(rendered(t, r)); !strings.Contains(page, "nothing proves that the IdP sent") {
		t.Error("it is not told")
	}
}

func TestScenariosLeftAreNotGreen(t *testing.T) {
	for name, s := range map[string]suite.ScenarioReport{
		"not run":         {ID: "S-09", NotJudged: []string{"not run"}},
		"refused":         {ID: "S-09", Attempts: 1, NotJudged: []string{"exchange 1: response refused: invalid signature"}},
		"no longer fits":  {ID: "S-09", Stale: true, NotJudged: []string{"the last attempt does not fit the current declarations or clock tolerance: repeat the scenario"}},
		"not declared":    {ID: "S-08", Stale: true, Missing: []string{"D-2"}, NotJudged: []string{"needs the declarations [D-2]"}},
		"nothing to do":   {ID: "S-16", Attempts: 1, NotJudged: []string{"the IdP asked for something, so there was no reuse to judge"}},
		"never available": {ID: "S-08", Missing: []string{"D-2"}, NotJudged: []string{"needs the declarations [D-2]"}},
	} {
		r := reportOf(suite.Met)
		r.Scenarios = []suite.ScenarioReport{s}
		green := newReportView(r).Headline.Tone == suite.Met
		if want := name == "nothing to do" || name == "never available"; green != want {
			t.Errorf("%s: green %v", name, green)
		}
	}
}

func TestGroups(t *testing.T) {
	r := reportOf(suite.Met, suite.Manual, suite.NotJudged, suite.NotMet, suite.Met, suite.Departs, suite.NotApplicable, suite.Recorded, suite.NotMet)
	v := newReportView(r)
	var got, order []string
	for _, g := range v.Groups {
		s := string(g.Outcome) + ":"
		for _, e := range g.Entries {
			s += " " + e.ID
		}
		got = append(got, s)
	}
	want := []string{"not met: R-d R-i", "departs from a recommendation: R-f", "not judged: R-c", "met: R-a R-e", "recorded: R-h", "not applicable: R-g"}
	if !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
	for _, e := range v.Requirements {
		order = append(order, e.ID)
	}
	if strings.Join(order, " ") != "R-d R-i R-f R-c R-a R-e R-h R-g" {
		t.Errorf("%q", order)
	}
	if len(v.Manual.Entries) != 1 || v.Manual.Entries[0].ID != "R-b" {
		t.Errorf("manual: %+v", v.Manual)
	}
	if v.Groups[0].Entries[1].Index != 8 {
		t.Error("the order of the profile is lost")
	}
	if n := len(v.Counts()); n != 7 {
		t.Errorf("%d counters", n)
	}
}

func TestVerdictsWorstFirst(t *testing.T) {
	r := reportOf(suite.Met)
	r.Entries[0].Verdicts = []suite.Verdict{{Scenario: "S-03", Outcome: suite.Met}, {Scenario: "S-05", Outcome: suite.NotJudged}, {Scenario: "S-09", Outcome: suite.NotMet}, {Scenario: "S-10", Outcome: suite.Met}}
	var got []string
	for _, v := range newReportView(r).Requirements[0].Told {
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

func TestScenarioInWords(t *testing.T) {
	at := began(0).Add(5 * time.Second)
	r := judged(suite.Declarations{General: true, UserG: true, RememberDevice: true},
		played("S-02", turn{pw, pw, asserts(at, passwordClass)}),
		played("S-03", turn{gen, gen, fails("")}),
		played("S-04", turn{gen, pw, nil}),
		played("S-10", turn{pw, pw, asserts(at, passwordClass)}, turn{second, nil, asserts(at, suite.GeneralID)}),
		played("S-08", turn{res, res, asserts(at, suite.PHRID)}),
		played("S-18", turn{pw, pw, asserts(at, passwordClass)}, turn{nil, nil, asserts(at, suite.GeneralID)}),
		&suite.Attempt{Scenario: "S-14", Exchanges: []*suite.Exchange{{Request: suite.PHR}, {Request: suite.General}}})
	want := map[string]string{
		"S-01": "recorded: ",
		"S-02": "met: ",
		"S-03": "not met: ",
		"S-04": "not met: ",
		"S-05": "not applicable: needs D-2, D-5",
		"S-08": "not judged: the attempt no longer counts",
		"S-09": "not judged: not run",
		"S-10": "not met: to be repeated",
		"S-14": "not judged: the attempt no longer counts",
		"S-18": "met: ",
	}
	v := newReportView(r)
	for _, s := range v.Scenarios {
		if w, ok := want[s.ID]; ok && string(s.Tone)+": "+s.Result != w {
			t.Errorf("%s is %s: %s", s.ID, s.Tone, s.Result)
		}
		if s.ID == "S-10" && (len(s.Rows) != 2 || len(s.Problems) != 1 || !slices.Equal(s.Problems[0].Entries, []string{"R-4.2.2.1-d"})) {
			t.Errorf("%+v, %+v", s.Rows, s.Problems)
		}
	}
	if !slices.Equal(v.Stale, []string{"S-08", "S-14"}) {
		t.Errorf("stale %q", v.Stale)
	}
}

func TestManualChecksThatDoNotApply(t *testing.T) {
	r := judged(suite.Declarations{General: true, UserG: true})
	v := newReportView(r)
	var manual []string
	for _, e := range v.Manual.Entries {
		manual = append(manual, e.ID)
	}
	if len(manual) != 11 || slices.Contains(manual, "R-3.5-a") {
		t.Errorf("%q", manual)
	}
	for _, id := range []string{"R-3.5-a", "R-3.5-b", "R-3.5-c", "R-4.1-d"} {
		if !slices.ContainsFunc(v.Requirements, func(e entryView) bool { return e.ID == id && e.Outcome == suite.NotApplicable && e.Says != "" }) {
			t.Errorf("%s is not among the requirements", id)
		}
	}
	if page := rendered(t, r); !strings.Contains(page, `Manual checks <small>0 of 10</small>`) || !strings.Contains(page, `Requirements <small>33</small>`) {
		t.Error("the tabs have other counts")
	}
}

func TestBreachLeftOutIsInTheSummary(t *testing.T) {
	r := judged(suite.Declarations{General: true, UserG: true}, played("S-08", turn{res, res, asserts(began(0), passwordClass)}))
	v := newReportView(r)
	if v.Headline.Tone != suite.NotJudged || !strings.Contains(v.Headline.Title, "had a requirement not met") {
		t.Errorf("%+v", v.Headline)
	}
	summary, _, _ := strings.Cut(rendered(t, r), `<section data-panel id="requirements"`)
	if !strings.Contains(summary, "“not met” in R-4.2.2.2-a") {
		t.Error("the warning is not in the summary")
	}
	if s := scenarioIn(r, "S-08"); !slices.Equal(s.LeftOut, []string{"R-4.2.2.2-a"}) || len(s.Verdicts) > 0 {
		t.Errorf("%+v", s)
	}
}

func scenarioIn(r *suite.Report, id string) suite.ScenarioReport {
	return r.Scenarios[slices.IndexFunc(r.Scenarios, func(s suite.ScenarioReport) bool { return s.ID == id })]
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
	pages := map[string]page{"saved": {file.String(), "", []string{themeJS, reportJS}, false, true}}
	for path, p := range map[string]page{
		"/":               {scripts: []string{themeJS, liveJS}, live: true},
		"/configuration":  {scripts: []string{themeJS}},
		"/scenarios/none": {scripts: []string{themeJS}},
		"/scenarios/S-03": {scripts: []string{themeJS, liveJS}, live: true},
		"/report":         {scripts: []string{themeJS, reportJS, liveJS}, live: true, meta: true},
		"/report.html":    {scripts: []string{themeJS, reportJS}, meta: true},
	} {
		p.body, p.header = get(path)
		pages[path] = p
	}
	c.reboot()
	closed := page{scripts: []string{themeJS, liveJS}, live: true}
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
		if (meta != nil) != p.meta || meta != nil && (meta[0] > strings.Index(p.body, "<style") || meta[0] > strings.Index(p.body, "<script")) {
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
	for name, js := range map[string]string{"report": reportJS, "live": liveJS, "theme": themeJS} {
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

func rendered(t *testing.T, r *suite.Report) string {
	t.Helper()
	var b strings.Builder
	if err := WriteReport(&b, r); err != nil {
		t.Fatal(err)
	}
	return scriptTag.ReplaceAllString(b.String(), "")
}

func badReport() *suite.Report {
	at := began(0).Add(5 * time.Second)
	claim := turn{gen, pw, asserts(at, suite.GeneralID)}
	return judged(everything, played("S-08", turn{res, res, asserts(at, suite.PHRID)}), played("S-04", claim), played("S-07", claim), played("S-03", turn{gen, gen, asserts(at, "<b>evil</b>")}),
		played("S-21", turn{pw, pw, asserts(at, passwordClass)}))
}

var tag = regexp.MustCompile(`(?s)<style>.*?</style>|<pre.*?</pre>|<[^>]*>`)

// visible is the text of a page, also the folded one, without the XML.
func visible(page string) string { return html.UnescapeString(tag.ReplaceAllString(page, " ")) }

// Each status has one name on the page, and its meaning is in every tab that shows it.
func TestStatusesAreExplained(t *testing.T) {
	names := map[string]bool{}
	for _, o := range severity {
		s := statuses[o]
		if s.Name == "" || s.Meaning == "" || names[s.Name] {
			t.Errorf("%s: %+v", o, s)
		}
		names[s.Name] = true
	}
	if len(statuses) != len(severity) {
		t.Error("a status that does not exist")
	}
	page := rendered(t, badReport())
	for _, id := range []string{"summary", "requirements", "scenarios"} {
		panel := page[strings.Index(page, `<section data-panel id="`+id+`"`):]
		panel = panel[:strings.Index(panel, "<ol")]
		for _, o := range []suite.Outcome{suite.NotMet, suite.Departs, suite.NotJudged, suite.Met, suite.Recorded, suite.Manual} {
			if text := visible(panel); !strings.Contains(text, statuses[o].Name) || !strings.Contains(text, statuses[o].Meaning) {
				t.Errorf("%s does not say what %q means", id, o)
			}
		}
	}
	if other := regexp.MustCompile(`(?i)breach|departs|debatable|recorded`).FindString(visible(page)); other != "" {
		t.Errorf("%q is another name for a status", other)
	}
}

// Our decisions are the rules. Their reasoning is in docs/.
func TestReportStatesTheRules(t *testing.T) {
	doubt := regexp.MustCompile(`(?i)\bA-\d+\b|debatable|the suite (accepts|allows|reads|applies)|\breading\b|\bdecision\b`)
	checked := map[string]bool{}
	check := func(text string) {
		t.Helper()
		if checked[text] {
			return
		}
		checked[text] = true
		if m := doubt.FindString(text); m != "" {
			t.Errorf("%q in %q", m, text)
		}
	}
	for _, p := range problemList {
		check(p.Title + " " + p.Should)
	}
	for _, s := range reasonTexts {
		check(s)
	}
	for _, a := range advices {
		check(a.Why + " " + a.Do)
	}
	eachCase(func(r *suite.Report) {
		s := r.Scenarios[0]
		for _, v := range s.Verdicts {
			if !checked[v.Reason] {
				checked[v.Reason] = true
				check(uncited(v.Reason) + " " + inPlainWords(v.Reason))
			}
		}
		for _, x := range slices.Concat(s.Notes, s.NotJudged) {
			check(uncited(x))
		}
		for _, f := range newFindings(r) {
			check(f.Look)
		}
	})
	at := began(0).Add(5 * time.Second)
	r := judged(everything, played("S-14", turn{gen, gen, asserts(at, suite.GeneralID)}, turn{nil, nil, asserts(at, suite.GeneralID)}),
		played("S-18", turn{pw, pw, asserts(at, passwordClass)}, turn{nil, nil, asserts(at.Add(-24*time.Hour), suite.GeneralID)}))
	check(visible(rendered(t, r)))
}

// The page shows one case of a problem and names the other scenarios.
func TestProblemIsShort(t *testing.T) {
	r := badReport()
	page := rendered(t, r)
	f := newFindings(r)[0]
	if f.Kind != "false-general" || !slices.Equal(f.Also(), []string{"S-07"}) {
		t.Fatalf("%s, %q", f.Kind, f.Also())
	}
	row := page[strings.Index(page, `id="`+f.ID+`"`):]
	text := strings.Join(strings.Fields(visible(row[:strings.Index(row, "</li>")])), " ")
	for _, want := range []string{f.Title, "not met", "General MFA", "The password, but not the second factor", "Success with General MFA", f.Should, f.Look, "S-04", "S-07", "R-4.2.2.1-d", "R-4.2.2.3-a"} {
		if !strings.Contains(text, want) {
			t.Errorf("%q is missing in %q", want, text)
		}
	}
	if n := len(strings.Fields(text)); n > 110 {
		t.Errorf("%d words: %s", n, text)
	}
}

// Light unless the reader chooses, and without JS there is nothing to choose with.
func TestTheme(t *testing.T) {
	c := setup(t)
	c.post("/reports", nil)
	css, err := assets.ReadFile("assets/base.css")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(css), "prefers-color-scheme") || !regexp.MustCompile(`(?s)^[^}]*:root \{\s*color-scheme: light;`).Match(css) || !strings.Contains(string(css), "@media print { :root { color-scheme: light !important; } }") {
		t.Error("the system chooses the theme")
	}
	for _, path := range []string{"/", "/configuration", "/scenarios/S-03", "/scenarios/none", "/report", "/report.html"} {
		_, body, _ := c.do(http.MethodGet, path, "", "")
		head, rest, _ := strings.Cut(body, "<body>")
		control := regexp.MustCompile(`(?s)<div class="theme" hidden>.*?</div>`).FindString(rest)
		if !strings.Contains(head, themeJS) || strings.Index(head, themeJS) > strings.Index(head, "<style") {
			t.Errorf("%s: the theme comes after the first paint", path)
		}
		for _, o := range []string{"light", "dark", "system"} {
			if !strings.Contains(control, `<option value="`+o+`"`) {
				t.Errorf("%s: no way to choose %s", path, o)
			}
		}
		if main := strings.Index(rest, "<main"); main < strings.Index(rest, `class="theme"`) {
			t.Errorf("%s: a live update would replace the control", path)
		}
	}
}

// Without JS nothing is hidden for good: every control that needs it is hidden instead.
func TestReportWithoutJS(t *testing.T) {
	page := rendered(t, badReport())
	for _, form := range regexp.MustCompile(`(?s)<form.*?</form>`).FindAllString(page, -1) {
		if !regexp.MustCompile(`^<form[^>]* class="tools"[^>]* hidden`).MatchString(form) {
			t.Errorf("shown, but it needs JS: %.80s", form)
		}
		page = strings.Replace(page, form, "", 1)
	}
	for _, m := range regexp.MustCompile(`<button[^>]*>`).FindAllString(page, -1) {
		if !strings.Contains(m, " hidden") {
			t.Errorf("shown, but it needs JS: %s", m)
		}
	}
	for _, m := range regexp.MustCompile(`<section[^>]*data-panel[^>]*>`).FindAllString(page, -1) {
		if strings.Contains(m, "hidden") {
			t.Errorf("a section is lost: %s", m)
		}
	}
}

func TestTabs(t *testing.T) {
	page := rendered(t, badReport())
	var tabs, panels []string
	for _, m := range regexp.MustCompile(`<a data-tab href="#([a-z]+)">([^<]+)(?: <small>([^<]+)</small>)?</a>`).FindAllStringSubmatch(page, -1) {
		tabs = append(tabs, strings.TrimSpace(m[1]+" "+m[3]))
	}
	for _, m := range regexp.MustCompile(`<section data-panel id="([a-z]+)"`).FindAllStringSubmatch(page, -1) {
		panels = append(panels, m[1])
	}
	if !slices.Equal(tabs, []string{"summary", "requirements 29", "scenarios 21", "manual 0 of 13", "settings"}) {
		t.Errorf("%q", tabs)
	}
	if !slices.Equal(panels, []string{"summary", "requirements", "scenarios", "manual", "settings"}) {
		t.Errorf("%q", panels)
	}
}

// Every link leads to one place, and every problem, requirement and scenario is such a place.
func TestLinksLead(t *testing.T) {
	r := badReport()
	page := rendered(t, r)
	ids := map[string]int{}
	for _, m := range regexp.MustCompile(` id="([^"]+)"`).FindAllStringSubmatch(page, -1) {
		if ids[m[1]]++; ids[m[1]] > 1 {
			t.Errorf("%s is there twice", m[1])
		}
	}
	links := map[string]bool{}
	for _, m := range regexp.MustCompile(` href="#([^"]*)"`).FindAllStringSubmatch(page, -1) {
		links[m[1]] = true
		if ids[m[1]] != 1 {
			t.Errorf("#%s leads nowhere", m[1])
		}
	}
	for _, f := range newFindings(r) {
		if ids[f.ID] != 1 || !links[f.ID] {
			t.Errorf("%s has no place, or nothing leads to it", f.ID)
		}
		if !strings.Contains(page, f.Title) {
			t.Errorf("%s is not told", f.ID)
		}
	}
	for _, e := range r.Entries {
		if ids[e.ID] != 1 {
			t.Errorf("%s has no place", e.ID)
		}
	}
	for _, s := range r.Scenarios {
		if ids[s.ID] != 1 {
			t.Errorf("%s has no place", s.ID)
		}
	}
}

func TestFindingsShowWhatTheIdPSentAsText(t *testing.T) {
	page := rendered(t, badReport())
	if strings.Contains(page, "<b>evil") || !strings.Contains(page, "&lt;b&gt;evil&lt;/b&gt;") {
		t.Error("what the IdP sent is not text")
	}
}

func TestReportIsHonest(t *testing.T) {
	r := badReport()
	page := rendered(t, r)
	r.Disclaimer = suite.Disclaimer
	for _, want := range []string{suite.Disclaimer, "not a pass", "Tested, and nothing against it was seen."} {
		if !strings.Contains(page, want) {
			t.Errorf("%q is missing", want)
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
