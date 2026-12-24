package server

import (
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/suite"
)

// respond opens the exchange and posts what the IdP answers, or msg if there is one.
func (c *client) respond(x exchangeView, msg string) (int, string) {
	c.t.Helper()
	_, _, h := c.do(http.MethodGet, x.StartURL, "", "")
	if msg == "" {
		_, msg, _ = c.idp.SignIn(h.Get("Location"), x.Complete, 0)
	}
	code, body, _ := c.post("/saml/acs", url.Values{"SAMLResponse": {msg}, "RelayState": {x.ID}})
	return code, body
}

func TestResponseRecordedLeadsToTheQuestions(t *testing.T) {
	c := setup(t)
	var a attempt
	c.json(http.MethodPost, "/api/scenarios/S-06/attempts", nil, &a)
	code, body := c.respond(a.Exchanges[0], "")
	if code != http.StatusOK {
		t.Fatalf("%d %s", code, body)
	}
	c.shows("recorded", body, []string{"Response recorded",
		`<a class="button primary" href="/scenarios/S-06#exchange-1">Answer the questions of S-06</a>`,
		`<p class="hint">`, "in the browser where you follow the run", "Leave this one open if the scenario has another exchange"}, nil)
	c.shows("scenario", c.page("/scenarios/S-06"), []string{`id="exchange-1"`, "Q-1"}, nil)
}

// The button leads to the exchange that got the response, not always to the first.
func TestResponseRecordedInALaterExchange(t *testing.T) {
	c := setup(t)
	var a attempt
	c.json(http.MethodPost, "/api/scenarios/S-14/attempts", nil, &a)
	c.respond(a.Exchanges[0], "")
	c.idp.Clock.Advance(time.Duration(a.Exchanges[1].Wait) * time.Second)
	_, body := c.respond(a.Exchanges[1], "")
	c.shows("second", body, []string{`href="/scenarios/S-14#exchange-2"`}, []string{"#exchange-1"})
}

func TestResponseRefusedLeadsBack(t *testing.T) {
	c := setup(t)
	var a attempt
	c.json(http.MethodPost, "/api/scenarios/S-06/attempts", nil, &a)
	code, body := c.respond(a.Exchanges[0], "bm8=")
	if code != http.StatusBadRequest {
		t.Fatalf("%d %s", code, body)
	}
	c.shows("refused", body, []string{"Response refused", "it waits for a valid response", `href="/scenarios/S-06">Back to S-06</a>`}, []string{"questions"})
}

func (c *client) open(x exchangeView, code int) string {
	c.t.Helper()
	got, body, _ := c.do(http.MethodGet, x.StartURL, "", "")
	if got != code {
		c.t.Fatalf("%d, want %d: %s", got, code, body)
	}
	return body
}

func TestFinishedExchangeLeadsToItsScenario(t *testing.T) {
	c := setup(t)
	var a attempt
	c.json(http.MethodPost, "/api/scenarios/S-06/attempts", nil, &a)
	x := a.Exchanges[0]
	c.respond(x, "")
	want := []string{"Not possible", "This exchange is finished, so its address no longer works. The page of S-06 shows what to do next.", `href="/scenarios/S-06">Back to S-06</a>`}
	not := []string{"not possible now", "start the scenario again", `<a href="/">Home</a>`}
	c.shows("questions left", c.open(x, http.StatusConflict), want, not)
	c.json(http.MethodPost, "/api/exchanges/"+x.ID+"/answers", suite.Answers{Asked: x.Complete, Completed: x.Complete}, nil)
	c.shows("answered", c.open(x, http.StatusConflict), want, not)
}

func TestFailuresOfAKnownExchangeLeadToItsScenario(t *testing.T) {
	c := setup(t)
	var a attempt
	c.json(http.MethodPost, "/api/scenarios/S-14/attempts", nil, &a)
	first, second := a.Exchanges[0], a.Exchanges[1]
	link := `href="/scenarios/S-14">Back to S-14</a>`
	not := []string{"not possible now", `<a href="/">Home</a>`}

	unexpected := func(name string) {
		t.Helper()
		code, body, _ := c.post("/saml/acs", url.Values{"SAMLResponse": {"bm8="}, "RelayState": {first.ID}})
		if code != http.StatusConflict {
			t.Fatalf("%s: %d", name, code)
		}
		c.shows(name, body, []string{"No response is expected for this exchange.", link}, not)
	}
	unexpected("response before the start")
	c.shows("previous exchange", c.open(second, http.StatusConflict), []string{"The previous exchange has no response.", link}, not)
	_, _, h := c.do(http.MethodGet, first.StartURL, "", "")
	c.shows("already started", c.open(first, http.StatusConflict), []string{"This exchange has already started;", link}, not)
	_, msg, _ := c.idp.SignIn(h.Get("Location"), first.Complete, 0)
	c.post("/saml/acs", url.Values{"SAMLResponse": {msg}, "RelayState": {first.ID}})
	unexpected("second response")
	c.shows("wait", c.open(second, http.StatusTooEarly), []string{"Wait until ", link}, not)
	c.configure(map[string]any{"declarations": map[string]bool{}})
	c.shows("no longer fits", c.open(second, http.StatusConflict), []string{"This attempt at S-14 does not fit", link}, not)
}

func TestUnknownExchangeLeadsHome(t *testing.T) {
	c := setup(t)
	c.shows("unknown", c.open(exchangeView{StartURL: "/start/none"}, http.StatusNotFound), []string{"Not possible", `<a href="/">Home</a>`}, []string{"Back to"})
}

func TestExchangeOfAClosedReportKeepsItsMessage(t *testing.T) {
	c := setup(t)
	var a attempt
	c.json(http.MethodPost, "/api/scenarios/S-06/attempts", nil, &a)
	c.post("/reports", nil)
	c.shows("closed", c.open(a.Exchanges[0], http.StatusConflict),
		[]string{"The report is not open", "Continue it in the home page, in another window, and then reload this one.", `<a href="/">Home</a>`}, []string{"Back to"})
}

func TestResponseToAReplacedAttemptPromisesNoQuestions(t *testing.T) {
	c := setup(t)
	var a attempt
	c.json(http.MethodPost, "/api/scenarios/S-06/attempts", nil, &a)
	_, _, h := c.do(http.MethodGet, a.Exchanges[0].StartURL, "", "")
	c.post("/scenarios/S-06/attempts", nil)
	_, msg, relay := c.idp.SignIn(h.Get("Location"), a.Exchanges[0].Complete, 0)
	_, body, _ := c.post("/saml/acs", url.Values{"SAMLResponse": {msg}, "RelayState": {relay}})
	c.shows("replaced", body, []string{"Response recorded", "was started again, so this response does not count", `href="/scenarios/S-06">Back to S-06</a>`}, []string{"questions"})
}

func TestFailedFormsLeadToTheirScenario(t *testing.T) {
	c := setup(t)
	var a attempt
	c.json(http.MethodPost, "/api/scenarios/S-06/attempts", nil, &a)
	for _, action := range []string{"restart", "answers"} {
		_, body, _ := c.post("/exchanges/"+a.Exchanges[0].ID+"/"+action, url.Values{"scenario": {"S-06"}, "asked": {"password"}, "q2": {"trying"}})
		c.shows(action, body, []string{"Not possible", `href="/scenarios/S-06">Back to S-06</a>`}, nil)
		_, body, _ = c.post("/exchanges/"+a.Exchanges[0].ID+"/"+action, url.Values{"scenario": {"none"}, "asked": {"password"}, "q2": {"trying"}})
		c.shows(action+" of no scenario", body, []string{"Not possible", `<a href="/">Home</a>`}, nil)
	}
}
