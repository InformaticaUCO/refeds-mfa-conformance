package server

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/samlsp"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/config"
	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/configure"
	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/fakeidp"
	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/run"
	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/sp"
	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/suite"
)

type client struct {
	t    *testing.T
	base string
	http *http.Client
	idp  *fakeidp.IdP

	saved   []*suite.Report
	saveErr error

	dir     string
	reboot  func() // starts the suite again, with the same files
	handler func() http.Handler
}

func setup(t *testing.T) *client { return setupWith(t, false) }

func setupWith(t *testing.T, sign bool) *client {
	t.Helper()
	var h http.Handler
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r) }))
	t.Cleanup(srv.Close)
	base, _ := url.Parse(srv.URL)
	acs := base.JoinPath("saml", "acs")
	clock := fakeidp.NewClock(time.Now())
	idp := fakeidp.New(clock, "sp", acs.String())
	md, err := samlsp.ParseMetadata(idp.Metadata())
	if err != nil {
		t.Fatal(err)
	}
	key, cert := fakeidp.Pair("sp")
	s, err := sp.New(sp.Options{EntityID: "sp", ACS: *acs, Key: key, Certificate: cert, IdP: md, SignRequests: sign})
	if err != nil {
		t.Fatal(err)
	}
	settings := suite.Settings{Declarations: suite.Declarations{General: true, PHR: true, RememberDevice: true, UserG: true, UserP: true, UserPGeneral: true}, Tolerance: time.Minute}
	c := &client{t: t}
	dir := filepath.Join(t.TempDir(), "runs")
	file, err := config.Default(filepath.Join(filepath.Dir(dir), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	reboot := func() {
		rs := run.NewReports(dir, run.Setup{Settings: settings, SP: s}, clock.Now)
		h = New(rs, configure.New(file, rs, false), base, base.Host, func(rep *suite.Report) ([]string, error) {
			c.saved = append(c.saved, rep)
			return []string{"/dir/report.html", "/dir/report.json"}, c.saveErr
		})
	}
	reboot()
	*c = client{t: t, base: srv.URL, idp: idp, dir: dir, reboot: reboot, handler: func() http.Handler { return h }, http: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	return c
}

func (c *client) do(method, target, contentType, body string, header ...string) (int, string, http.Header) {
	c.t.Helper()
	if strings.HasPrefix(target, "/") {
		target = c.base + target
	}
	req, err := http.NewRequestWithContext(c.t.Context(), method, target, strings.NewReader(body))
	if err != nil {
		c.t.Fatal(err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for i := 0; i < len(header); i += 2 {
		if header[i] == "Host" {
			req.Host = header[i+1]
		}
		req.Header.Set(header[i], header[i+1])
	}
	resp, err := c.http.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		c.t.Fatal(err)
	}
	return resp.StatusCode, string(b), resp.Header
}

func (c *client) json(method, path string, in, out any) int {
	c.t.Helper()
	b, _ := json.Marshal(in)
	code, body, _ := c.do(method, path, "application/json", string(b))
	if out != nil {
		if err := json.NewDecoder(bytes.NewBufferString(body)).Decode(out); err != nil {
			c.t.Fatalf("%s %s: %v: %s", method, path, err, body)
		}
	}
	return code
}

func (c *client) post(path string, form url.Values, header ...string) (int, string, http.Header) {
	c.t.Helper()
	return c.do(http.MethodPost, path, "application/x-www-form-urlencoded", form.Encode(), header...)
}

type attempt struct {
	Exchanges []exchangeView `json:"exchanges"`
}

// signIn opens the start URL as the browser would, and posts the response.
func (c *client) signIn(idp *fakeidp.IdP, x exchangeView) *fakeidp.Login {
	c.t.Helper()
	code, body, h := c.do(http.MethodGet, x.StartURL, "", "")
	if code != http.StatusFound {
		c.t.Fatalf("start: %d %s", code, body)
	}
	login, msg, relay := idp.SignIn(h.Get("Location"), x.Complete, time.Duration(x.Pause)*time.Second)
	code, body, _ = c.post("/saml/acs", url.Values{"SAMLResponse": {msg}, "RelayState": {relay}}, "Origin", "https://idp.example.org", "Sec-Fetch-Site", "cross-site")
	if code != http.StatusOK {
		c.t.Fatalf("ACS: %d %s", code, body)
	}
	return login
}

// A whole run by the API alone, as another project would drive it.
func TestAutomation(t *testing.T) {
	c := setup(t)
	var list []scenarioView
	c.json(http.MethodGet, "/api/scenarios", nil, &list)
	if len(list) != len(suite.Scenarios) {
		t.Fatalf("%d scenarios", len(list))
	}
	for _, s := range list {
		if s.Exchanges == 0 {
			continue
		}
		idp := fakeidp.New(c.idp.Clock, "sp", c.base+"/saml/acs")
		idp.Remembered = s.ID == "S-18" || s.ID == "S-19"
		var a attempt
		if code := c.json(http.MethodPost, "/api/scenarios/"+s.ID+"/attempts", nil, &a); code != http.StatusCreated {
			t.Fatalf("%s: %d", s.ID, code)
		}
		for i, x := range a.Exchanges {
			if i > 0 {
				var st struct {
					NotBefore time.Time `json:"not_before"`
				}
				c.json(http.MethodGet, "/api/exchanges/"+x.ID, nil, &st)
				d := st.NotBefore.Sub(idp.Clock.Now())
				if d.Seconds() != x.Wait {
					t.Errorf("%s: wait_seconds %v, but %v left", s.ID, x.Wait, d)
				}
				if d > 0 {
					code, _, h := c.do(http.MethodGet, x.StartURL, "", "")
					if code != http.StatusTooEarly || h.Get("Retry-After") != strconv.Itoa(int(d.Seconds())) {
						t.Errorf("%s: too early gives %d, Retry-After %q", s.ID, code, h.Get("Retry-After"))
					}
					idp.Clock.Advance(d)
				}
			}
			login := c.signIn(idp, x)
			ans := suite.Answers{Asked: append([]suite.Factor{}, login.Asked...), Completed: login.Completed}
			if x.Pause > 0 {
				ans.Pause = suite.PauseBetween
			}
			if code := c.json(http.MethodPost, "/api/exchanges/"+x.ID+"/answers", ans, nil); code != http.StatusNoContent {
				t.Fatalf("%s: answers %d", s.ID, code)
			}
		}
	}
	var rep suite.Report
	c.json(http.MethodGet, "/api/report", nil, &rep)
	if rep.HasNotMet || rep.Summary[suite.NotJudged] > 0 || rep.Summary[suite.Met] < 26 {
		t.Errorf("%+v", rep.Summary)
	}
}

func TestPages(t *testing.T) {
	c := setup(t)
	if code, _, h := c.post("/reports", nil); code != http.StatusSeeOther || h.Get("Location") != "/" {
		t.Fatalf("new report: %d", code)
	}
	code, body, h := c.do(http.MethodGet, "/", "", "")
	if code != http.StatusOK || !strings.Contains(body, "S-21") || !strings.Contains(h.Get("Content-Security-Policy"), "default-src 'none'") {
		t.Fatalf("%d %s", code, body)
	}
	if code, _, h := c.post("/scenarios/S-03/attempts", nil); code != http.StatusSeeOther || h.Get("Location") != "/scenarios/S-03" {
		t.Fatalf("start: %d", code)
	}
	_, body, _ = c.do(http.MethodGet, "/scenarios/S-03", "", "")
	i := strings.Index(body, c.base+"/start/")
	if i < 0 {
		t.Fatal(body)
	}
	start := body[i : i+len(c.base+"/start/")+32]
	id := start[len(start)-32:]
	c.idp.Edit = nil
	c.signIn(c.idp, exchangeView{StartURL: start, Complete: []suite.Factor{suite.Password, suite.SecondFactor}})
	_, body, _ = c.do(http.MethodGet, "/scenarios/S-03", "", "")
	if !strings.Contains(body, "Q-1") || strings.Contains(body, "Q-2") {
		t.Error("with a response, only Q-1 is asked")
	}
	form := url.Values{"scenario": {"S-03"}, "asked": {"password", "second-factor"}, "completed": {"password", "second-factor"}, "choice": {"on"}}
	if code, body, _ := c.post("/exchanges/"+id+"/answers", form, "Origin", c.base); code != http.StatusSeeOther {
		t.Fatalf("answers: %d %s", code, body)
	}
	_, body, _ = c.do(http.MethodGet, "/scenarios/S-03", "", "")
	if !strings.Contains(body, `name="choice" checked`) || !strings.Contains(body, "choose among") {
		t.Error("the choice is not recorded")
	}
	if !regexp.MustCompile(`R-4\.2\.2\.1-a</a> .*<span class="o met">`).MatchString(body) {
		t.Error(body)
	}
	_, body, _ = c.do(http.MethodGet, "/scenarios/S-09", "", "")
	if !strings.Contains(body, "wait 2m10s") {
		t.Error("the wait is not shown")
	}
	c.post("/scenarios/S-09/attempts", nil)
	if _, body, _ = c.do(http.MethodGet, "/scenarios/S-09", "", ""); !strings.Contains(body, "not before the first") {
		t.Error("the step does not say where the pause goes")
	}
}

func TestQ2(t *testing.T) {
	c := setup(t)
	var a attempt
	c.json(http.MethodPost, "/api/scenarios/S-04/attempts", nil, &a)
	c.do(http.MethodGet, a.Exchanges[0].StartURL, "", "")
	_, body, _ := c.do(http.MethodGet, "/scenarios/S-04", "", "")
	if !strings.Contains(body, "Q-2") {
		t.Error("Q-2 not asked")
	}
	c.post("/exchanges/"+a.Exchanges[0].ID+"/answers", url.Values{"scenario": {"S-04"}, "asked": {"password"}, "completed": {"password"}, "q2": {"stranded"}})
	var rep suite.Report
	c.json(http.MethodGet, "/api/report", nil, &rep)
	if !rep.HasNotMet {
		t.Error("a stranded user is a breach")
	}
}

func TestEarlyAnswersByTheAPI(t *testing.T) {
	c := setup(t)
	var a attempt
	c.json(http.MethodPost, "/api/scenarios/S-03/attempts", nil, &a)
	x := a.Exchanges[0]
	_, _, h := c.do(http.MethodGet, x.StartURL, "", "")
	answer := func(in map[string]any) {
		t.Helper()
		if code := c.json(http.MethodPost, "/api/exchanges/"+x.ID+"/answers", in, nil); code != http.StatusNoContent {
			t.Fatal(code)
		}
	}
	answer(map[string]any{"asked": []string{"password"}, "completed": []string{"password"}, "still_trying": true})
	login, msg, relay := c.idp.SignIn(h.Get("Location"), x.Complete, 0)
	c.post("/saml/acs", url.Values{"SAMLResponse": {msg}, "RelayState": {relay}})
	var rep suite.Report
	c.json(http.MethodGet, "/api/report", nil, &rep)
	if rep.HasNotMet || rep.Summary[suite.Met] > 0 {
		t.Errorf("judged by the early answers: %+v", rep.Summary)
	}
	answer(map[string]any{"asked": login.Asked, "completed": login.Completed})
	rep = suite.Report{}
	c.json(http.MethodGet, "/api/report", nil, &rep)
	if rep.HasNotMet || rep.Summary[suite.Met] == 0 {
		t.Errorf("not judged by the confirmed answers: %+v", rep.Summary)
	}
}

// What the IdP sends is shown, never run.
func TestUntrustedContentIsEscaped(t *testing.T) {
	c := setup(t)
	const evil = `&lt;script&gt;alert(1)&lt;/script&gt;`
	c.idp.Decide = func(l *fakeidp.Login) { l.Assert(evil) }
	var a attempt
	c.json(http.MethodPost, "/api/scenarios/S-03/attempts", nil, &a)
	c.signIn(c.idp, a.Exchanges[0])
	c.json(http.MethodPost, "/api/exchanges/"+a.Exchanges[0].ID+"/answers", suite.Answers{Asked: []suite.Factor{suite.Password, suite.SecondFactor}, Completed: []suite.Factor{suite.Password, suite.SecondFactor}}, nil)
	for _, p := range []string{"/report", "/scenarios/S-03", "/"} {
		_, body, _ := c.do(http.MethodGet, p, "", "")
		ours := []string{themeJS, liveJS}
		if p == "/report" {
			ours = []string{themeJS, reportJS, liveJS}
		}
		if got := scriptsOf(t, body); !slices.Equal(got, ours) {
			t.Errorf("%s runs what the IdP sent", p)
		}
		if p == "/report" && !strings.Contains(body, "alert(1)") {
			t.Error("the evidence is missing")
		}
	}
}

// An IdP that knows the SP only by its metadata checks a signed request and encrypts the assertion.
func TestSignedRequestAndEncryptedAssertion(t *testing.T) {
	c := setupWith(t, true)
	_, body, _ := c.do(http.MethodGet, "/saml/metadata", "", "")
	var md saml.EntityDescriptor
	if err := xml.Unmarshal([]byte(body), &md); err != nil {
		t.Fatal(err)
	}
	d := md.SPSSODescriptors[0]
	if d.AuthnRequestsSigned == nil || !*d.AuthnRequestsSigned {
		t.Error("the metadata does not say that requests are signed")
	}
	certs := map[string]*x509.Certificate{}
	for _, k := range d.KeyDescriptors {
		der, err := base64.StdEncoding.DecodeString(k.KeyInfo.X509Data.X509Certificates[0].Data)
		if err != nil {
			t.Fatal(err)
		}
		if certs[k.Use], err = x509.ParseCertificate(der); err != nil {
			t.Fatal(err)
		}
	}
	c.idp.Encrypt = certs["encryption"]
	var a attempt
	c.json(http.MethodPost, "/api/scenarios/S-03/attempts", nil, &a)
	x := a.Exchanges[0]
	_, _, h := c.do(http.MethodGet, x.StartURL, "", "")
	_, query, _ := strings.Cut(h.Get("Location"), "?")
	signed, sig, _ := strings.Cut(query, "&Signature=")
	sig, err := url.QueryUnescape(sig)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(sig)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(signed, "RelayState=") || !strings.Contains(signed, "SigAlg=") {
		t.Errorf("signed part %q", signed)
	}
	if err := certs["signing"].CheckSignature(x509.SHA256WithRSA, []byte(signed), raw); err != nil {
		t.Errorf("signature of the request: %v", err)
	}
	_, msg, relay := c.idp.SignIn(h.Get("Location"), x.Complete, 0)
	if plain, _ := base64.StdEncoding.DecodeString(msg); !strings.Contains(string(plain), "EncryptedAssertion") || strings.Contains(string(plain), suite.GeneralID) {
		t.Error("the assertion is not encrypted")
	}
	if code, body, _ := c.post("/saml/acs", url.Values{"SAMLResponse": {msg}, "RelayState": {relay}}); code != http.StatusOK {
		t.Fatalf("%d %s", code, body)
	}
	c.json(http.MethodPost, "/api/exchanges/"+x.ID+"/answers", suite.Answers{Asked: x.Complete, Completed: x.Complete}, nil)
	var one struct {
		Result suite.ScenarioReport `json:"result"`
	}
	c.json(http.MethodGet, "/api/scenarios/S-03", nil, &one)
	if len(one.Result.Verdicts) == 0 || len(one.Result.NotJudged) > 0 {
		t.Errorf("%+v", one.Result)
	}
	for _, v := range one.Result.Verdicts {
		if v.Outcome != suite.Met {
			t.Errorf("%+v", v)
		}
	}
}

func TestReportOnDemand(t *testing.T) {
	c := setup(t)
	var a attempt
	c.json(http.MethodPost, "/api/scenarios/S-04/attempts", nil, &a)
	c.idp.Decide = func(l *fakeidp.Login) { l.Assert(suite.GeneralID) }
	c.signIn(c.idp, a.Exchanges[0])
	c.json(http.MethodPost, "/api/exchanges/"+a.Exchanges[0].ID+"/answers", suite.Answers{Asked: []suite.Factor{suite.Password}, Completed: []suite.Factor{suite.Password}}, nil)
	var out struct {
		Files     []string              `json:"files"`
		HasNotMet bool                  `json:"has_not_met"`
		Summary   map[suite.Outcome]int `json:"summary"`
	}
	if code := c.json(http.MethodPost, "/api/report", nil, &out); code != http.StatusOK || !out.HasNotMet || len(out.Files) != 2 || out.Summary[suite.NotMet] == 0 {
		t.Errorf("%d %+v", code, out)
	}
	if len(c.saved) != 1 || !c.saved[0].HasNotMet {
		t.Errorf("saved %d reports", len(c.saved))
	}
	if code := c.json(http.MethodPost, "/api/reset", nil, nil); code != http.StatusNoContent {
		t.Errorf("reset: %d", code)
	}
	c.json(http.MethodPost, "/api/report", nil, &out)
	if out.HasNotMet {
		t.Error("the breach outlives the reset")
	}
	c.saveErr = errors.New("disk full")
	if code := c.json(http.MethodPost, "/api/report", nil, nil); code != http.StatusInternalServerError {
		t.Errorf("a report that cannot be written: %d", code)
	}
	if code := c.json(http.MethodGet, "/api/scenarios/S-99", nil, nil); code != http.StatusNotFound {
		t.Errorf("unknown scenario: %d", code)
	}
	if code, _, _ := c.post("/api/reset", nil, "Origin", "https://evil.example.org", "Sec-Fetch-Site", "cross-site"); code != http.StatusForbidden {
		t.Errorf("reset from another site: %d", code)
	}
}

func TestRestart(t *testing.T) {
	c := setup(t)
	var a attempt
	c.json(http.MethodPost, "/api/scenarios/S-03/attempts", nil, &a)
	x := a.Exchanges[0]
	if code, _, _ := c.do(http.MethodGet, x.StartURL, "", "", "Sec-Purpose", "prefetch;prerender"); code != http.StatusServiceUnavailable {
		t.Errorf("prefetch: %d", code)
	}
	_, _, h := c.do(http.MethodGet, x.StartURL, "", "")
	if h.Get("Location") == "" {
		t.Fatal("a prefetch used up the start")
	}
	if code, body, _ := c.do(http.MethodGet, x.StartURL, "", ""); code != http.StatusConflict || !strings.Contains(body, "already started") {
		t.Errorf("reload: %d %s", code, body)
	}
	if code, body, _ := c.post("/saml/acs", url.Values{"SAMLResponse": {"bm8="}, "RelayState": {x.ID}}); code != http.StatusBadRequest || !strings.Contains(body, "still open") {
		t.Errorf("refused message: %d %s", code, body)
	}
	_, body, _ := c.do(http.MethodGet, "/scenarios/S-03", "", "")
	if !strings.Contains(body, "/exchanges/"+x.ID+"/restart") {
		t.Error("no way to restart in the page")
	}
	if !strings.Contains(body, "start the scenario again") {
		t.Error("the page does not say when a restart is not enough")
	}
	if code, _, h := c.post("/exchanges/"+x.ID+"/restart", url.Values{"scenario": {"S-03"}}); code != http.StatusSeeOther || h.Get("Location") != "/scenarios/S-03" {
		t.Errorf("restart: %d", code)
	}
	if code := c.json(http.MethodPost, "/api/exchanges/"+x.ID+"/restart", nil, nil); code != http.StatusConflict {
		t.Errorf("restart of an exchange not started: %d", code)
	}
	c.do(http.MethodGet, x.StartURL, "", "")
	if code := c.json(http.MethodPost, "/api/exchanges/"+x.ID+"/restart", nil, nil); code != http.StatusNoContent {
		t.Errorf("restart by the API: %d", code)
	}
	c.signIn(c.idp, x)
}

func TestUnsignedIsFlaggedInTheReport(t *testing.T) {
	for _, signed := range []bool{true, false} {
		c := setup(t)
		c.idp.SignResponse = signed
		var a attempt
		c.json(http.MethodPost, "/api/scenarios/S-04/attempts", nil, &a)
		c.signIn(c.idp, a.Exchanges[0])
		c.json(http.MethodPost, "/api/exchanges/"+a.Exchanges[0].ID+"/answers", suite.Answers{Asked: []suite.Factor{suite.Password}, Completed: []suite.Factor{suite.Password}}, nil)
		_, body, _ := c.do(http.MethodGet, "/report", "", "")
		_, entries, _ := strings.Cut(body, `id="requirements"`)
		entries, _, _ = strings.Cut(entries, `id="scenarios"`)
		if strings.Contains(entries, "(unsigned message)") == signed {
			t.Errorf("signed %v: wrong flag in the table of requirements", signed)
		}
	}
}

func TestRefusals(t *testing.T) {
	c := setup(t)
	big := url.Values{"SAMLResponse": {strings.Repeat("A", maxResponse+1)}, "RelayState": {"x"}}
	if code, _, _ := c.post("/saml/acs", big); code != http.StatusRequestEntityTooLarge {
		t.Errorf("huge response: %d", code)
	}
	if code, _, _ := c.post("/saml/acs", url.Values{"RelayState": {"x"}}); code != http.StatusNotFound {
		t.Errorf("unknown RelayState: %d", code)
	}
	if code, _, _ := c.post("/scenarios/S-03/attempts", nil, "Origin", "https://evil.example.org", "Sec-Fetch-Site", "cross-site"); code != http.StatusForbidden {
		t.Errorf("cross-site request: %d", code)
	}
	if code, _, _ := c.do(http.MethodGet, "/api/report", "", "", "Host", "evil.example.org"); code != http.StatusMisdirectedRequest {
		t.Errorf("DNS rebinding: %d", code)
	}
	if code := c.json(http.MethodPost, "/api/scenarios/S-01/attempts", nil, nil); code != http.StatusConflict {
		t.Errorf("S-01: %d", code)
	}
	if code := c.json(http.MethodPost, "/api/exchanges/none/answers", map[string]any{"asked": []string{}, "still_trying": true}, nil); code != http.StatusNotFound {
		t.Errorf("unknown exchange: %d", code)
	}
	if code := c.json(http.MethodPost, "/api/exchanges/none/answers", map[string]any{"wrong": 1}, nil); code != http.StatusBadRequest {
		t.Errorf("unknown field: %d", code)
	}
}

func TestMetadata(t *testing.T) {
	c := setup(t)
	if code, body, _ := c.do(http.MethodGet, "/saml/metadata", "", ""); code != http.StatusOK || !strings.Contains(body, c.base+"/saml/acs") {
		t.Errorf("%d %s", code, body)
	}
}

func TestStateOfAnExchange(t *testing.T) {
	refused := &suite.Observation{Refusal: "wrong audience"}
	for want, x := range map[string]*suite.Exchange{
		"not started": {},
		"waiting":     {Sent: clock},
		"refused":     {Sent: clock, Response: refused, Answers: &suite.Answers{StillTrying: &yes}},
		"abandoned":   {Sent: clock, Response: refused, Answers: &suite.Answers{StillTrying: &no, WayOut: &no}},
		"received":    {Sent: clock, Response: arrived},
	} {
		if got := state(x); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}
