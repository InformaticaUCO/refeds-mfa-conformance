package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/fakeidp"
	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/suite"
)

func (c *client) page(path string) string {
	c.t.Helper()
	_, body, _ := c.do(http.MethodGet, path, "", "")
	i, j := strings.Index(body, "<main"), strings.Index(body, "</main>")
	if i < 0 || j < 0 {
		c.t.Fatalf("%s: no <main>: %s", path, body)
	}
	return body[i:j]
}

func (c *client) shows(name, page string, want, not []string) {
	c.t.Helper()
	for _, s := range want {
		if !strings.Contains(page, s) {
			c.t.Errorf("%s: %q is missing", name, s)
		}
	}
	for _, s := range not {
		if strings.Contains(page, s) {
			c.t.Errorf("%s: %q is there", name, s)
		}
	}
	if c.t.Failed() {
		c.t.Fatal(page)
	}
}

func (c *client) configure(edit map[string]any) {
	c.t.Helper()
	if code := c.json(http.MethodPost, "/api/configuration", edit, nil); code != http.StatusOK {
		c.t.Fatalf("configuration: %d", code)
	}
}

// A change of the configuration reaches the pages, also if it closes the report they show.
func TestConfigurationRefreshesThePages(t *testing.T) {
	c := fresh(t, false)
	events := listen(t.Context(), t, c.base)
	last := event(t, events)
	changed := func(name string) {
		t.Helper()
		// A change that is also saved in the report may come as two events.
		for v := event(t, events); ; v = event(t, events) {
			if v == last {
				t.Errorf("%s: nothing new", name)
			}
			last = v
			if strings.Contains(c.page("/"), `data-version="`+v+`"`) {
				return
			}
		}
	}
	c.configure(map[string]any{"idp_metadata_xml": string(c.idp.Metadata()), "declarations": map[string]bool{"D-1": true, "D-4": true}})
	changed("first configuration")
	c.shows("ready", c.page("/"), []string{`href="/configuration"`, "New report"}, []string{"No IdP yet"})
	c.post("/reports", nil)
	changed("new report")
	var a attempt
	c.json(http.MethodPost, "/api/scenarios/S-03/attempts", nil, &a)
	changed("attempt")
	c.shows("available", c.page("/scenarios/S-03"), []string{`id="address"`}, nil)

	c.configure(map[string]any{"declarations": map[string]bool{}})
	changed("declarations")
	c.shows("withdrawn", c.page("/scenarios/S-03"), []string{"Not available", "does not count"}, []string{`id="address"`})
	c.shows("home", c.page("/"), []string{`href="/configuration"`, "of 5 scenarios done"}, nil)

	c.configure(map[string]any{"idp_metadata_xml": strings.Replace(string(c.idp.Metadata()), fakeidp.EntityID, otherIdP, 1)})
	changed("another IdP")
	c.shows("home, closed", c.page("/"), []string{otherIdP, "continue a saved one", "/continue"}, []string{"scenarios/S-03"})
	c.shows("scenario, closed", c.page("/scenarios/S-02"), []string{"No report is open", "data-version="}, nil)
	c.shows("report, closed", c.page("/report"), []string{"No report is open", "data-version="}, nil)
}

func TestHomeAsPanel(t *testing.T) {
	c := setup(t)
	c.shows("no report", c.page("/"), []string{"New report"}, []string{"/report.html", `href="/report"`, "Next scenario", "/scenarios/"})
	c.post("/reports", nil)
	c.shows("empty", c.page("/"), []string{"0 of 20 scenarios done", "Next scenario", "Go to S-02", `href="/report.html" download`, `href="/report.json" download`, `action="/reports"`, "From the metadata"}, []string{"/continue"})
	var a attempt
	c.json(http.MethodPost, "/api/scenarios/S-04/attempts", nil, &a)
	c.shows("under way", c.page("/"), []string{"Go on with S-04", "open the address of exchange 1"}, nil)
	c.signIn(c.idp, a.Exchanges[0])
	c.shows("response", c.page("/"), []string{"Go on with S-04", "answer the questions of exchange 1"}, nil)
	c.json(http.MethodPost, "/api/exchanges/"+a.Exchanges[0].ID+"/answers", password, nil)
	c.shows("done", c.page("/"), []string{"1 of 20 scenarios done", "Go to S-02", `href="/report?outcome=met"`}, nil)

	c.configure(map[string]any{"declarations": map[string]bool{}})
	c.shows("fewer declarations", c.page("/"), []string{"Needs D-1, D-4"}, nil)
}

func TestScenarioStepByStep(t *testing.T) {
	c := setup(t)
	const (
		begin    = `action="/scenarios/S-14/attempts"`
		address  = `id="address"`
		count    = "data-left"
		await    = "Waiting for the response"
		q1, q2   = "Q-1.", "Q-2."
		restart  = "/restart"
		next     = "Next: S-15"
		forLater = "Leave this one for later"
		correct  = "Correct the answers"
	)
	c.shows("no report", c.page("/scenarios/S-14"), []string{"No report is open", `href="/"`}, []string{begin, address, q1, forLater})
	c.post("/reports", nil)
	page := func(name string, want ...string) string {
		t.Helper()
		var not []string
		for _, s := range []string{address, count, await, q1, q2, restart, next, forLater, correct} {
			found := false
			for _, w := range want {
				found = found || strings.HasPrefix(w, s)
			}
			if !found {
				not = append(not, s)
			}
		}
		p := c.page("/scenarios/S-14")
		c.shows(name, p, append(want, begin), not)
		return p
	}
	page("start", forLater, "Close all the private windows")
	c.post("/scenarios/S-14/attempts", nil)
	var one struct {
		Result suite.ScenarioReport `json:"result"`
	}
	c.json(http.MethodGet, "/api/scenarios/S-14", nil, &one)
	xs := one.Result.Exchanges
	view := func(i int) exchangeView {
		return exchangeView{StartURL: c.base + "/start/" + xs[i].ID, Complete: []suite.Factor{suite.Password, suite.SecondFactor}}
	}
	send := func(i int, form url.Values) {
		t.Helper()
		form.Set("scenario", "S-14")
		if code, body, h := c.post("/exchanges/"+xs[i].ID+"/answers", form); code != http.StatusSeeOther || h.Get("Location") != "/scenarios/S-14" {
			t.Fatalf("%d %s", code, body)
		}
	}

	page("first address", address, c.base+"/start/"+xs[0].ID, forLater, "password, second-factor")
	c.do(http.MethodGet, view(0).StartURL, "", "")
	page("waiting", await, restart, q1, q2, forLater)
	c.post("/saml/acs", url.Values{"SAMLResponse": {"bm8="}, "RelayState": {xs[0].ID}})
	page("refused", await, restart, q1, q2, forLater, "Response refused")
	c.post("/exchanges/"+xs[0].ID+"/restart", url.Values{"scenario": {"S-14"}})
	page("restarted", address, forLater)
	c.signIn(c.idp, view(0))
	page("questions", q1, forLater, "Save the answers")
	send(0, url.Values{"asked": {"password"}, "completed": {"password"}, "q2": {"trying"}})
	page("a form from before the response", q1, forLater, "The response arrived at", "before you knew", "Confirm the answers", `value="password" aria-label="password completed" checked`)
	send(0, url.Values{"asked": {"password", "second-factor"}, "completed": {"password", "second-factor"}})
	page("wait", count+`="10"`, correct, q1, forLater, "Asked for: password, second-factor")
	c.idp.Clock.Advance(4 * time.Second)
	page("less wait", count+`="6"`, correct, q1, forLater)
	c.idp.Clock.Advance(6 * time.Second)
	page("second address", address, c.base+"/start/"+xs[1].ID, correct, q1, forLater)
	c.do(http.MethodGet, view(1).StartURL, "", "")
	send(1, url.Values{"q2": {"stranded"}})
	p := page("abandoned", correct, q1, q2, next, "no way forward or back")
	if !strings.Contains(p, `value="stranded" checked`) {
		t.Error("Q-2 is not filled in")
	}
	send(1, url.Values{"q2": {"trying"}, "asked": {"password"}})
	page("corrected, so it waits again", await, restart, correct, q1, q2, forLater, `value="trying" required checked`)
	c.post("/exchanges/"+xs[1].ID+"/restart", nil)
	c.signIn(c.idp, view(1))
	send(1, url.Values{})
	page("done", correct, q1, next, "Asked for: nothing", "Not judged: exchange 2: it was restarted")
	c.shows("without a tester", c.page("/scenarios/S-01"), []string{"Nothing to do here", "R-4.3-g", "Next: S-02"}, []string{"/attempts"})
}

// Half an answer, given before the response, is asked again.
func TestAnswersFromBeforeTheResponse(t *testing.T) {
	c := setup(t)
	var a attempt
	c.json(http.MethodPost, "/api/scenarios/S-03/attempts", nil, &a)
	x := a.Exchanges[0]
	_, _, h := c.do(http.MethodGet, x.StartURL, "", "")
	c.post("/exchanges/"+x.ID+"/answers", url.Values{"asked": {"password"}, "q2": {"trying"}})
	_, msg, relay := c.idp.SignIn(h.Get("Location"), x.Complete, 0)
	c.post("/saml/acs", url.Values{"SAMLResponse": {msg}, "RelayState": {relay}})
	c.shows("scenario", c.page("/scenarios/S-03"), []string{"Q-1.", `id="result"`}, []string{"Correct the answers", "Next: ", "Q-2."})
}

func TestReportNeedsAnOpenOne(t *testing.T) {
	c := setup(t)
	for _, path := range []string{"/report", "/report.html", "/report.json"} {
		code, body, h := c.do(http.MethodGet, path, "", "")
		if code != http.StatusConflict || !strings.Contains(body, "No report is open") || !strings.Contains(body, `href="/"`) || h.Get("Content-Disposition") != "" {
			t.Errorf("%s: %d %s", path, code, body)
		}
	}
	c.post("/reports", nil)
	if code, body, _ := c.do(http.MethodGet, "/report", "", ""); code != http.StatusOK || !strings.Contains(body, "not judged") || !strings.Contains(body, "data-version=") {
		t.Errorf("%d %s", code, body)
	}
	_, body, h := c.do(http.MethodGet, "/report.html", "", "")
	if h.Get("Content-Disposition") != `attachment; filename="report.html"` || strings.Contains(body, "data-version") || strings.Contains(body, "EventSource") || strings.Contains(body, `href="/`) {
		t.Errorf("not the saved file: %v", h)
	}
	_, body, h = c.do(http.MethodGet, "/report.json", "", "")
	var rep suite.Report
	if err := json.Unmarshal([]byte(body), &rep); err != nil || len(rep.Entries) == 0 || h.Get("Content-Disposition") != `attachment; filename="report.json"` {
		t.Errorf("%v %v", err, h)
	}
	if len(c.saved) > 0 {
		t.Error("a download wrote the files of the suite")
	}
}

// An attempt that no longer counts shows without opening its row.
func TestStaleAttemptIsVisible(t *testing.T) {
	c := setup(t)
	idp := c.idp
	var a attempt
	c.json(http.MethodPost, "/api/scenarios/S-10/attempts", nil, &a)
	for i, x := range a.Exchanges {
		idp.Clock.Advance(time.Duration(i) * 130 * time.Second)
		login := c.signIn(idp, x)
		c.json(http.MethodPost, "/api/exchanges/"+x.ID+"/answers", suite.Answers{Asked: login.Asked, Completed: login.Completed}, nil)
	}
	c.json(http.MethodPost, "/api/scenarios/S-08/attempts", nil, nil)
	if p := c.page("/report") + c.page("/") + c.page("/scenarios/S-10"); strings.Contains(p, "no longer count") || strings.Contains(p, "does not count") {
		t.Error("they fit")
	}
	c.configure(map[string]any{"clock_tolerance": "5m", "declarations": map[string]bool{"D-1": true, "D-3": true, "D-4": true, "D-5": true, "D-6": true}})

	_, file, _ := c.do(http.MethodGet, "/report.html", "", "")
	for name, p := range map[string]string{"page": c.page("/report"), "file": file} {
		visible := regexp.MustCompile(`(?s)<details[^>]*>(<summary>.*?</summary>).*?</details>`).ReplaceAllString(p, "$1")
		c.shows(name, visible, []string{
			`<b>Repeat</b> <a href="#S-10">`, `<a href="#S-08">`, "The settings changed, so the last attempt no longer counts", "not judged: the attempt no longer counts",
		}, nil)
	}
	c.shows("home", c.page("/"), []string{"Repeat it: the attempt no longer counts", "Its attempt no longer counts: needs D-2", "Go to S-02"}, nil)
	c.shows("scenario", c.page("/scenarios/S-10"), []string{"The last attempt does not count", "Start again"}, nil)
}

// What the live pages need to change by themselves.
func TestPagesCarryTheVersion(t *testing.T) {
	c := setup(t)
	c.post("/reports", nil)
	version := event(t, listen(t.Context(), t, c.base))
	for _, path := range []string{"/", "/scenarios/S-03", "/report"} {
		if p := c.page(path); !strings.HasPrefix(p, `<main data-version="`+version+`"`) {
			t.Errorf("%s: %.80s, want %s", path, p, version)
		}
	}
}

// Q-3 and Q-4 are in the form, and the style shows them by what is ticked, without JS.
func TestQuestionsThatNotEveryExchangeNeeds(t *testing.T) {
	c := setup(t)
	const (
		q3, q4  = `name="verification"`, `name="pause"`
		left    = "One question is left"
		choose3 = `name="verification" value="no" checked`
		choose4 = `name="pause" value="elsewhere" checked`
	)
	css, err := assets.ReadFile("assets/guide.css")
	if err != nil {
		t.Fatal(err)
	}
	if s := string(css); !strings.Contains(s, "@supports selector(:has(*))") || strings.Index(s, ".q3") < strings.Index(s, "@supports") {
		t.Error("a browser without :has never shows the questions")
	}
	begin := func(scenario string) []exchangeView {
		var a attempt
		c.json(http.MethodPost, "/api/scenarios/"+scenario+"/attempts", nil, &a)
		return a.Exchanges
	}
	answer := func(id string, form url.Values) {
		t.Helper()
		if code, body, _ := c.post("/exchanges/"+id+"/answers", form); code != http.StatusSeeOther {
			t.Fatalf("%d %s", code, body)
		}
	}
	c.idp.Passwordless = true

	x := begin("S-08")[0]
	x.Complete = key
	c.signIn(c.idp, x)
	c.shows("S-08", c.page("/scenarios/S-08"), []string{q3, `class="q3"`, "Do not know"}, []string{q4, left, " required"})
	form := url.Values{"asked": {"phishing-resistant"}, "completed": {"phishing-resistant"}}
	answer(x.ID, form)
	c.shows("not answered", c.page("/scenarios/S-08"), []string{q3, left, `value="phishing-resistant" aria-label="phishing-resistant completed" checked`}, []string{"Correct the answers", "before you knew"})
	c.shows("home", c.page("/"), []string{"answer the questions of exchange 1"}, nil)
	c.shows("to do", c.page("/report"), []string{`<b>Finish</b> <a href="#S-08">`, "Answer the question in the scenario"}, nil)
	form.Set("verification", "no")
	answer(x.ID, form)
	c.shows("answered", c.page("/scenarios/S-08"), []string{choose3, "Correct the answers", "phishing-resistant without a PIN, fingerprint or face"}, []string{left})
	c.shows("to do", c.page("/report"), []string{`<b>Repeat</b> <a href="#S-08">`, "this user cannot test Phishing-Resistant MFA"}, nil)
	form.Set("verification", "maybe")
	if code, _, _ := c.post("/exchanges/"+x.ID+"/answers", form); code != http.StatusBadRequest {
		t.Errorf("unknown answer: %d", code)
	}

	c.idp.FreshBrowser()
	x = begin("S-09")[0]
	c.shows("S-09, no response", c.page("/scenarios/S-09"), nil, []string{q4})
	c.signIn(c.idp, x)
	c.shows("S-09", c.page("/scenarios/S-09"), []string{q4, `class="q4"`, "2m10s"}, []string{left})
	form = url.Values{"asked": {"password", "second-factor"}, "completed": {"password", "second-factor"}}
	answer(x.ID, form)
	c.shows("S-09, not answered", c.page("/scenarios/S-09"), []string{q4, left}, nil)
	form.Set("pause", "elsewhere")
	answer(x.ID, form)
	c.shows("S-09, answered", c.page("/scenarios/S-09"), []string{choose4, "Correct the answers"}, []string{left})

	c.idp.FreshBrowser()
	x = begin("S-09")[0]
	x.Pause = 0
	c.signIn(c.idp, x)
	c.shows("S-09, too short to ask", c.page("/scenarios/S-09"), nil, []string{q4})

	// The password of an earlier exchange counts too.
	c.idp.FreshBrowser()
	xs := begin("S-11")
	c.idp.Passwordless = false
	c.signIn(c.idp, xs[0])
	answer(xs[0].ID, url.Values{"asked": {"password"}, "completed": {"password"}})
	c.signIn(c.idp, xs[1])
	c.shows("after a password", c.page("/scenarios/S-11"), []string{`class="q3 after-password"`}, nil)
	answer(xs[1].ID, url.Values{"asked": {"phishing-resistant"}, "completed": {"phishing-resistant"}})
	c.shows("after a password, answered", c.page("/scenarios/S-11"), nil, []string{left})
}

func TestNewAnswersByTheAPI(t *testing.T) {
	c := setup(t)
	c.idp.Passwordless = true
	var a attempt
	c.json(http.MethodPost, "/api/scenarios/S-08/attempts", nil, &a)
	x := a.Exchanges[0]
	x.Complete = key
	c.signIn(c.idp, x)
	send := func(more map[string]any) int {
		in := map[string]any{"asked": key, "completed": key}
		for k, v := range more {
			in[k] = v
		}
		return c.json(http.MethodPost, "/api/exchanges/"+x.ID+"/answers", in, nil)
	}
	state := func() string {
		var one struct {
			Result suite.ScenarioReport `json:"result"`
		}
		c.json(http.MethodGet, "/api/scenarios/S-08", nil, &one)
		return strings.Join(one.Result.NotJudged, "; ")
	}
	if code := send(nil); code != http.StatusNoContent || !strings.Contains(state(), "Q-3 not answered") {
		t.Errorf("an existing call: %d %q", code, state())
	}
	for _, bad := range []map[string]any{{"user_verification": "maybe"}, {"user_verification": true}, {"pause": "later"}, {"verified": "yes"}} {
		if code := send(bad); code != http.StatusBadRequest {
			t.Errorf("%v: %d", bad, code)
		}
	}
	if code := send(map[string]any{"user_verification": "yes"}); code != http.StatusNoContent || state() != "" {
		t.Errorf("%d %q", code, state())
	}
}

var folded = regexp.MustCompile(`(?s)<details[^>]*>.*?</details>`)

// waitingPage starts a scenario and opens its first address.
func (c *client) waitingPage(id string) string {
	c.t.Helper()
	var a attempt
	c.json(http.MethodPost, "/api/scenarios/"+id+"/attempts", nil, &a)
	c.do(http.MethodGet, a.Exchanges[0].StartURL, "", "")
	return c.page("/scenarios/" + id)
}

// In S-20 a stranded user is an expected result, so it is not hidden.
func TestStrandedUserIsVisibleInS20(t *testing.T) {
	c := setup(t)
	p := c.waitingPage("S-20")
	c.shows("visible", folded.ReplaceAllString(p, ""), []string{"Waiting for the response", "The user cannot go on", "Q-1.", "Q-2."}, []string{"/restart"})
	c.shows("folded", strings.Join(folded.FindAllString(p, -1), ""), []string{"<summary>The login was lost</summary>", "/restart"}, []string{"Q-1."})
	if n := strings.Count(p, "Q-1."); n != 1 {
		t.Errorf("the questions are there %d times", n)
	}
}

func TestNoResponseIsFoldedElsewhere(t *testing.T) {
	c := setup(t)
	p := c.waitingPage("S-03")
	c.shows("visible", folded.ReplaceAllString(p, ""), []string{"Waiting for the response"}, []string{"The user cannot go on", "Q-1.", "/restart"})
	c.shows("folded", p, []string{"<summary>The user cannot go on, or the login was lost</summary>"}, nil)
	if strings.Index(p, "<h3>The user cannot go on</h3>") > strings.Index(p, "<h3>The login was lost</h3>") {
		t.Error("the lost login is first")
	}
	if n := strings.Count(p, "Q-1."); n != 1 {
		t.Errorf("the questions are there %d times", n)
	}
}

// While it waits, the form must not look like the next thing to do.
func TestWaitingStandsOut(t *testing.T) {
	c := setup(t)
	for _, id := range []string{"S-20", "S-03"} {
		p := c.waitingPage(id)
		c.shows(id, p, []string{"nothing to answer until the response arrives", "Save the answers"}, []string{`class="primary"`})
		if strings.Index(p, "Waiting for the response") > strings.Index(p, "Q-1.") {
			t.Errorf("%s: the questions are first", id)
		}
	}
}

func TestOpenHere(t *testing.T) {
	c := setup(t)
	const (
		copyIt = `<button type="button" class="primary" data-copy-address hidden>Copy the address</button>`
		once   = "It works only once."
		clean  = "only if this browser has no session or cookies of the IdP"
		before = "may have a session or cookies of the IdP"
		same   = "only if the user did the earlier exchanges in this browser"
	)
	for _, tt := range []struct {
		id        string
		want, not []string
	}{
		{"S-10", []string{clean, "needs a fresh one"}, []string{before, same}},
		{"S-18", []string{before, "“Before”"}, []string{clean, same, "a fresh one"}},
	} {
		c.idp.FreshBrowser()
		var a attempt
		c.json(http.MethodPost, "/api/scenarios/"+tt.id+"/attempts", nil, &a)
		link := func(i int) string { return `<a class="button" href="` + a.Exchanges[i].StartURL + `">Open here</a>` }
		c.shows(tt.id, c.page("/scenarios/"+tt.id), append(tt.want, copyIt, link(0), once), tt.not)
		login := c.signIn(c.idp, a.Exchanges[0])
		c.json(http.MethodPost, "/api/exchanges/"+a.Exchanges[0].ID+"/answers", suite.Answers{Asked: login.Asked, Completed: login.Completed}, nil)
		c.idp.Clock.Advance(130 * time.Second)
		c.shows(tt.id+", exchange 2", c.page("/scenarios/"+tt.id), []string{copyIt, link(1), once, same}, []string{clean, before, "a fresh one"})
	}
}

// The IdP has answered, so nothing else may arrive.
func TestRefusedResponseDoesNotAskToWait(t *testing.T) {
	c := setup(t)
	for id, summary := range map[string]string{"S-03": "No valid response arrives", "S-20": "Try the login again"} {
		var a attempt
		c.json(http.MethodPost, "/api/scenarios/"+id+"/attempts", nil, &a)
		c.respond(a.Exchanges[0], "bm8=")
		c.shows(id, c.page("/scenarios/"+id), []string{"Response refused", "<summary>" + summary + "</summary>", "/restart"},
			[]string{"nothing to answer until", "The login was lost", "the window was closed"})
	}
}
