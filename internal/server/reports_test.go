package server

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/run"
	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/suite"
)

// The operator chooses in the home page; a login under way survives a restart of the suite.
func TestContinueInThePages(t *testing.T) {
	c := setup(t)
	_, body, _ := c.do(http.MethodGet, "/", "", "")
	if !strings.Contains(body, `action="/reports"`) || strings.Contains(body, "/continue") || strings.Contains(body, "/scenarios/") {
		t.Errorf("the first page only offers a new report: %s", body)
	}
	c.post("/reports", nil)
	var a attempt
	c.json(http.MethodPost, "/api/scenarios/S-03/attempts", nil, &a)
	x := a.Exchanges[0]
	_, _, h := c.do(http.MethodGet, x.StartURL, "", "")
	login, msg, relay := c.idp.SignIn(h.Get("Location"), x.Complete, 0)
	response := url.Values{"SAMLResponse": {msg}, "RelayState": {relay}}

	c.reboot()
	_, body, _ = c.do(http.MethodGet, "/", "", "")
	if !strings.Contains(body, `action="/reports"`) || strings.Contains(body, "/scenarios/") {
		t.Errorf("a report continues by itself: %s", body)
	}
	_, after, ok := strings.Cut(body, `action="`+"/reports/")
	id, _, ok2 := strings.Cut(after, "/continue")
	if !ok || !ok2 {
		t.Fatalf("nothing to continue: %s", body)
	}
	for name, try := range map[string]func() (int, string, http.Header){
		"response": func() (int, string, http.Header) {
			return c.post("/saml/acs", response, "Origin", "https://idp.example.org")
		},
		"start":   func() (int, string, http.Header) { return c.do(http.MethodGet, x.StartURL, "", "") },
		"answers": func() (int, string, http.Header) { return c.post("/exchanges/"+x.ID+"/answers", nil) },
		"restart": func() (int, string, http.Header) { return c.post("/exchanges/"+x.ID+"/restart", nil) },
	} {
		if code, body, _ := try(); code != http.StatusConflict || !strings.Contains(body, id) || !strings.Contains(body, "Continue it") || !strings.Contains(body, "reload") {
			t.Errorf("%s: %d %s", name, code, body)
		}
	}
	if code, body, _ := c.do(http.MethodGet, "/api/exchanges/"+x.ID, "", ""); code != http.StatusConflict || !strings.Contains(body, id) {
		t.Errorf("API: %d %s", code, body)
	}
	if code, _, h := c.post("/reports/"+id+"/continue", nil); code != http.StatusSeeOther || h.Get("Location") != "/" {
		t.Fatalf("continue: %d", code)
	}
	if code, body, _ := c.post("/saml/acs", response, "Origin", "https://idp.example.org"); code != http.StatusOK {
		t.Fatalf("the same response, reloaded: %d %s", code, body)
	}
	c.json(http.MethodPost, "/api/exchanges/"+x.ID+"/answers", suite.Answers{Asked: login.Asked, Completed: login.Completed}, nil)
	_, body, _ = c.do(http.MethodGet, "/", "", "")
	if !strings.Contains(body, "/scenarios/S-03") || !strings.Contains(body, "1 of 20") || strings.Contains(body, "/continue") {
		t.Errorf("open: %s", body)
	}
}

func TestReportsAPI(t *testing.T) {
	c := setup(t)
	var list []run.Saved
	if c.json(http.MethodGet, "/api/reports", nil, &list); list == nil || len(list) != 0 {
		t.Errorf("%+v", list)
	}
	if code := c.json(http.MethodPost, "/api/report", nil, nil); code != http.StatusConflict || len(c.saved) > 0 {
		t.Errorf("without a report there is nothing to write: %d", code)
	}
	var empty suite.Report
	if code := c.json(http.MethodGet, "/api/report", nil, &empty); code != http.StatusOK || len(empty.Entries) == 0 {
		t.Errorf("report so far: %d", code)
	}
	if code := c.json(http.MethodPost, "/api/reset", nil, nil); code != http.StatusNoContent {
		t.Errorf("reset of nothing: %d", code)
	}
	if code := c.json(http.MethodPost, "/api/scenarios/S-03/attempts", nil, nil); code != http.StatusCreated {
		t.Fatalf("attempt: %d", code)
	}
	if c.json(http.MethodGet, "/api/reports", nil, &list); len(list) != 1 || !list[0].Open || list[0].Scenarios != 20 {
		t.Fatalf("the first attempt makes the report: %+v", list)
	}
	first := list[0].ID
	var made run.Saved
	if code := c.json(http.MethodPost, "/api/reports", nil, &made); code != http.StatusCreated || !made.Open || made.ID == first {
		t.Errorf("create: %d %+v", code, made)
	}
	c.reboot()
	if code := c.json(http.MethodPost, "/api/reports/"+first+"/continue", nil, &made); code != http.StatusOK || !made.Open || made.ID != first {
		t.Errorf("continue: %d %+v", code, made)
	}
	var one struct {
		Result suite.ScenarioReport `json:"result"`
	}
	if c.json(http.MethodGet, "/api/scenarios/S-03", nil, &one); one.Result.Attempts != 1 {
		t.Errorf("%+v", one)
	}
	if code, _, _ := c.post("/api/reports", nil, "Origin", "https://evil.example.org", "Sec-Fetch-Site", "cross-site"); code != http.StatusForbidden {
		t.Errorf("from another site: %d", code)
	}
}

func TestReportsThatCannotContinue(t *testing.T) {
	c := setup(t)
	c.post("/reports", nil)
	evil := `{"version":1,"idp":"<script>alert(1)</script>"}`
	for name, s := range map[string]string{filepath.Join(c.dir, "bad.json"): "{", filepath.Join(c.dir, "evil.json"): evil, filepath.Join(c.dir, "..", "outside.json"): "{}"} {
		if err := os.WriteFile(name, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_, body, _ := c.do(http.MethodGet, "/", "", "")
	if !strings.Contains(body, "damaged") || strings.Contains(body, "/reports/bad/continue") || strings.Contains(body, "<script>alert") {
		t.Error(body)
	}
	for id, want := range map[string]int{"bad": http.StatusConflict, "missing": http.StatusNotFound, "..%2Foutside": http.StatusNotFound, "%2e%2e%2foutside": http.StatusNotFound} {
		for _, api := range []string{"", "/api"} {
			if code, body, _ := c.post(api+"/reports/"+id+"/continue", nil); code != want {
				t.Errorf("%s %s: %d %s", api, id, code, body)
			}
		}
	}
	if b, _ := os.ReadFile(filepath.Join(c.dir, "bad.json")); string(b) != "{" {
		t.Error("the file changed")
	}
}

// The IdP answers only once, so a response that cannot be saved has to be sent again.
func TestResponseThatCannotBeSaved(t *testing.T) {
	c := setup(t)
	var a attempt
	c.json(http.MethodPost, "/api/scenarios/S-03/attempts", nil, &a)
	_, _, h := c.do(http.MethodGet, a.Exchanges[0].StartURL, "", "")
	_, msg, relay := c.idp.SignIn(h.Get("Location"), a.Exchanges[0].Complete, 0)
	response := url.Values{"SAMLResponse": {msg}, "RelayState": {relay}}
	if err := os.Rename(c.dir, c.dir+"-moved"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(c.dir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, body, _ := c.post("/saml/acs", response); code != http.StatusInternalServerError || !strings.Contains(body, "reload") {
		t.Errorf("%d %s", code, body)
	}
	if err := os.Remove(c.dir); err != nil {
		t.Fatal(err)
	}
	if code, body, _ := c.post("/saml/acs", response); code != http.StatusOK {
		t.Errorf("reloaded: %d %s", code, body)
	}
}
