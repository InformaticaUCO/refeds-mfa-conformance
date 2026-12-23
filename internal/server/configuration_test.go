package server

import (
	"bytes"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/config"
	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/configure"
	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/fakeidp"
	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/run"
	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/sp"
	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/suite"
)

const otherIdP = "https://other.example.org/idp"

// fresh starts the suite in an empty directory.
func fresh(t *testing.T, readOnly bool) *client {
	t.Helper()
	var h http.Handler
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r) }))
	t.Cleanup(srv.Close)
	base, _ := url.Parse(srv.URL)
	dir := t.TempDir()
	file, err := config.Default(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	clock := fakeidp.NewClock(time.Now())
	key, cert := fakeidp.Pair("sp")
	s, err := sp.New(sp.Options{EntityID: "sp", ACS: *base.JoinPath("saml", "acs"), Key: key, Certificate: cert})
	if err != nil {
		t.Fatal(err)
	}
	rs := run.NewReports(filepath.Join(dir, "runs"), run.Setup{Settings: suite.Settings{Tolerance: time.Minute}, SP: s}, clock.Now)
	h = New(rs, configure.New(file, rs, readOnly), base, base.Host, nil)
	return &client{t: t, base: srv.URL, idp: fakeidp.New(clock, "sp", base.JoinPath("saml", "acs").String()), dir: dir,
		http: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

// send posts the form of the configuration, with the file if there is one.
func (c *client) send(form url.Values, file string, header ...string) (int, string, http.Header) {
	c.t.Helper()
	var b bytes.Buffer
	w := multipart.NewWriter(&b)
	for k, vs := range form {
		for _, v := range vs {
			_ = w.WriteField(k, v)
		}
	}
	name := ""
	if file != "" {
		name = `<b>idp.xml`
	}
	f, _ := w.CreateFormFile("metadata_file", name) // a browser sends an empty one if none was chosen
	_, _ = io.WriteString(f, file)
	_ = w.Close()
	return c.do(http.MethodPost, "/configuration", w.FormDataContentType(), b.String(), header...)
}

func hidden(t *testing.T, body, name string) string {
	t.Helper()
	_, after, ok := strings.Cut(body, `name="`+name+`" value="`)
	if !ok {
		t.Fatalf("no field %s: %s", name, body)
	}
	v, _, _ := strings.Cut(after, `"`)
	return v
}

func several(idp *fakeidp.IdP) string {
	one := string(idp.Metadata())
	return `<EntitiesDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata">` + one + strings.Replace(one, fakeidp.EntityID, otherIdP, 1) + `</EntitiesDescriptor>`
}

// From an empty directory to a judged scenario.
func TestWizard(t *testing.T) {
	c := fresh(t, false)
	if code, _, h := c.do(http.MethodGet, "/", "", ""); code != http.StatusSeeOther || h.Get("Location") != "/configuration" {
		t.Fatalf("home: %d %v", code, h)
	}
	if code, _, h := c.post("/reports", nil); code != http.StatusSeeOther || h.Get("Location") != "/configuration" {
		t.Errorf("new report: %d", code)
	}
	if code := c.json(http.MethodPost, "/api/reports", nil, nil); code != http.StatusConflict {
		t.Errorf("new report in the API: %d", code)
	}
	code, body, h := c.do(http.MethodGet, "/configuration", "", "")
	if code != http.StatusOK || strings.Contains(body, "<script") || h.Get("Content-Security-Policy") != csp {
		t.Errorf("%d %s", code, body)
	}
	for _, want := range []string{c.base + "/saml/acs", `href="/saml/metadata" download`, "D-6", "asks anyway", `name="clock_tolerance"`, `value="60s"`, "http://localhost:8642"} {
		if !strings.Contains(body, want) {
			t.Errorf("no %s", want)
		}
	}
	if code, body, _ := c.do(http.MethodGet, "/saml/metadata", "", ""); code != http.StatusOK || !strings.Contains(body, c.base+"/saml/acs") {
		t.Errorf("SP metadata: %d", code)
	}
	code, body, h = c.send(url.Values{"D-1": {"on"}, "D-4": {"on"}, "clock_tolerance": {"30s"}}, string(c.idp.Metadata()))
	if code != http.StatusSeeOther || h.Get("Location") != "/" {
		t.Fatalf("%d %s", code, body)
	}
	c.post("/reports", nil)
	var a attempt
	if code := c.json(http.MethodPost, "/api/scenarios/S-04/attempts", nil, &a); code != http.StatusCreated {
		t.Fatalf("%d", code)
	}
	login := c.signIn(c.idp, a.Exchanges[0])
	c.json(http.MethodPost, "/api/exchanges/"+a.Exchanges[0].ID+"/answers", suite.Answers{Asked: login.Asked, Completed: login.Completed}, nil)
	var rep suite.Report
	c.json(http.MethodGet, "/api/report", nil, &rep)
	if rep.IdP != fakeidp.EntityID || rep.Tolerance != "30s" || rep.Summary[suite.Met] == 0 {
		t.Errorf("%s %s %v", rep.IdP, rep.Tolerance, rep.Summary)
	}
	if _, body, _ := c.do(http.MethodGet, "/", "", ""); !strings.Contains(body, `href="/configuration"`) {
		t.Error("no way back to the configuration")
	}
}

func TestInvalidConfiguration(t *testing.T) {
	c := fresh(t, false)
	form := url.Values{"idp_metadata": {"http://idp.example.org/<x>"}, "clock_tolerance": {"soon"}, "D-3": {"on"}, "sign_requests": {"on"}}
	code, body, _ := c.send(form, "")
	if code != http.StatusBadRequest {
		t.Errorf("%d", code)
	}
	for _, want := range []string{`value="http://idp.example.org/&lt;x&gt;"`, "is not https", `value="soon"`, "not a duration such as 60s, of 24h at most: &#34;soon&#34;", `name="D-3" checked`, `name="sign_requests" checked`} {
		if !strings.Contains(body, want) {
			t.Errorf("no %s in %s", want, body)
		}
	}
	if strings.Contains(body, `name="D-1" checked`) || strings.Contains(body, "<x>") {
		t.Error(body)
	}
	if code, body, _ = c.send(url.Values{"clock_tolerance": {"1s"}, "upload": {"forged"}}, ""); code != http.StatusBadRequest || !strings.Contains(body, "choose it again") {
		t.Errorf("forged upload: %d %s", code, body)
	}
	if code, body, _ = c.send(url.Values{"clock_tolerance": {"1s"}}, strings.Repeat(" ", config.MaxMetadata+1)); code != http.StatusBadRequest || !strings.Contains(body, "larger than") {
		t.Errorf("large file: %d", code)
	}
	if code, _, _ = c.post("/configuration", url.Values{"clock_tolerance": {"1s"}}); code != http.StatusBadRequest {
		t.Errorf("no multipart: %d", code)
	}
	if files, _ := os.ReadDir(c.dir); len(files) > 0 {
		t.Errorf("%v", files)
	}
}

// Without JS, the file cannot be chosen again for the user, so the suite keeps it.
func TestChooseAmongSeveralIdPs(t *testing.T) {
	c := fresh(t, false)
	code, body, _ := c.send(url.Values{"clock_tolerance": {"7s"}}, several(c.idp))
	if code != http.StatusBadRequest || !strings.Contains(body, `<option value="`+otherIdP+`"`) || !strings.Contains(body, "&lt;b&gt;idp.xml") || !strings.Contains(body, `value="7s"`) {
		t.Fatalf("%d %s", code, body)
	}
	form := url.Values{"clock_tolerance": {"7s"}, "upload": {hidden(t, body, "upload")}, "idp_entity_id": {otherIdP}}
	if code, body, _ := c.send(form, ""); code != http.StatusSeeOther {
		t.Fatalf("%d %s", code, body)
	}
	var v configure.View
	if c.json(http.MethodGet, "/api/configuration", nil, &v); v.IdP != otherIdP || v.Tolerance != "7s" {
		t.Errorf("%+v", v)
	}
}

func TestEditInThePage(t *testing.T) {
	c := fresh(t, false)
	md := string(c.idp.Metadata())
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits++; _, _ = io.WriteString(w, md) }))
	defer srv.Close()
	base := url.Values{"idp_metadata": {srv.URL}, "clock_tolerance": {"60s"}, "D-1": {"on"}, "D-4": {"on"}}
	if code, body, _ := c.send(base, ""); code != http.StatusSeeOther {
		t.Fatalf("%d %s", code, body)
	}
	if code, body, h := c.send(base, ""); code != http.StatusSeeOther || h.Get("Location") != "/configuration?saved=yes" || hits != 1 {
		t.Errorf("%d %d %s", code, hits, body)
	}
	base.Set("refresh", "on")
	if c.send(base, ""); hits != 2 {
		t.Errorf("not fetched again: %d", hits)
	}
	base.Del("refresh")
	c.post("/reports", nil)
	if code, body, _ := c.send(base, ""); code != http.StatusConflict || !strings.Contains(body, "opened") {
		t.Errorf("a page older than the open report: %d %s", code, body)
	}
	_, body, _ := c.do(http.MethodGet, "/configuration", "", "")
	base.Set("report", hidden(t, body, "report"))
	code, _, h := c.send(base, strings.Replace(md, fakeidp.EntityID, otherIdP, 1)) // the file replaces the address
	if code != http.StatusSeeOther || h.Get("Location") != "/configuration?saved=closed" {
		t.Errorf("%d %v", code, h)
	}
	if _, body, _ := c.do(http.MethodGet, "/configuration?saved=closed", "", ""); !strings.Contains(body, otherIdP) || !strings.Contains(body, "was closed") {
		t.Error(body)
	}
}

func TestConfigurationAPI(t *testing.T) {
	c := fresh(t, false)
	var v struct {
		configure.View
		Closed string `json:"closed_report"`
	}
	if code := c.json(http.MethodGet, "/api/configuration", nil, &v); code != http.StatusOK || v.Ready || v.Fixed.Listen != "127.0.0.1:8642" {
		t.Errorf("%d %+v", code, v)
	}
	var bad struct {
		Error  string            `json:"error"`
		Fields map[string]string `json:"fields"`
		IdPs   []string          `json:"idps"`
	}
	if code := c.json(http.MethodPost, "/api/configuration", map[string]any{"idp_metadata_xml": several(c.idp), "clock_tolerance": "x"}, &bad); code != http.StatusBadRequest ||
		bad.Error == "" || len(bad.Fields) != 2 || len(bad.IdPs) != 2 {
		t.Errorf("%d %+v", code, bad)
	}
	if code := c.json(http.MethodPost, "/api/configuration", map[string]any{"idp_metadata_xml": string(c.idp.Metadata()), "declarations": map[string]bool{"D-1": true, "D-4": true}}, &v); code != http.StatusOK || !v.Ready || !v.Declarations.UserG {
		t.Errorf("%d %+v", code, v)
	}
	for _, k := range []string{"listen", "base_url", "entity_id", "key_file", "certificate_file", "report_dir", "fixed"} {
		if code := c.json(http.MethodPost, "/api/configuration", map[string]any{k: "/tmp/x"}, &bad); code != http.StatusBadRequest || !strings.Contains(bad.Error, k) {
			t.Errorf("%s: %d %+v", k, code, bad)
		}
	}
	if code := c.json(http.MethodPost, "/api/configuration", map[string]any{"idp_metadata": "/etc/passwd"}, nil); code != http.StatusBadRequest {
		t.Errorf("path: %d", code)
	}
	if _, body, _ := c.do(http.MethodGet, "/api/configuration", "", ""); strings.Contains(body, "PRIVATE KEY") {
		t.Error(body)
	}
	c.post("/reports", nil)
	other := strings.Replace(string(c.idp.Metadata()), fakeidp.EntityID, otherIdP, 1)
	if code := c.json(http.MethodPost, "/api/configuration", map[string]any{"idp_metadata_xml": other}, &v); code != http.StatusOK || v.Closed == "" || v.IdP != otherIdP {
		t.Errorf("%d %+v", code, v)
	}
}

func TestConfigurationIsProtected(t *testing.T) {
	c := fresh(t, false)
	evil := []string{"Origin", "https://evil.example.org", "Sec-Fetch-Site", "cross-site"}
	if code, _, _ := c.send(nil, string(c.idp.Metadata()), evil...); code != http.StatusForbidden {
		t.Errorf("form: %d", code)
	}
	if code, _, _ := c.do(http.MethodPost, "/api/configuration", "text/plain", `{"clock_tolerance":"1s"}`, evil...); code != http.StatusForbidden {
		t.Errorf("API: %d", code)
	}
	for _, path := range []string{"/configuration", "/api/configuration"} {
		if code, _, _ := c.do(http.MethodGet, path, "", "", "Host", "evil.example.org"); code != http.StatusMisdirectedRequest {
			t.Errorf("%s with another host: %d", path, code)
		}
	}
}

func TestReadOnlyConfiguration(t *testing.T) {
	c := fresh(t, true)
	if code, body, _ := c.send(url.Values{"clock_tolerance": {"1s"}}, string(c.idp.Metadata())); code != http.StatusForbidden || !strings.Contains(body, "-allow-remote") {
		t.Errorf("form: %d", code)
	}
	if code := c.json(http.MethodPost, "/api/configuration", map[string]any{"clock_tolerance": "1s"}, nil); code != http.StatusForbidden {
		t.Errorf("API: %d", code)
	}
	_, body, _ := c.do(http.MethodGet, "/configuration", "", "")
	if !strings.Contains(body, "-allow-remote") || !strings.Contains(body, "<fieldset disabled") || strings.Contains(body, "<button") {
		t.Error(body)
	}
	if files, _ := os.ReadDir(c.dir); len(files) > 0 {
		t.Errorf("%v", files)
	}
}

func TestUnwritableConfiguration(t *testing.T) {
	c := fresh(t, false)
	if err := os.MkdirAll(filepath.Join(c.dir, "config.json", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	code, body, _ := c.send(url.Values{"clock_tolerance": {"9s"}}, string(c.idp.Metadata()))
	if code != http.StatusInternalServerError || !strings.Contains(body, "could not be saved") || !strings.Contains(body, `value="9s"`) || hidden(t, body, "upload") == "" {
		t.Errorf("%d %s", code, body)
	}
	if _, _, h := c.do(http.MethodGet, "/", "", ""); h.Get("Location") != "/configuration" {
		t.Error("it is configured")
	}
}

// Nobody sees a mixture of two configurations, and no response is lost.
func TestConfigurationDuringRequests(t *testing.T) {
	c := fresh(t, false)
	c.json(http.MethodPost, "/api/configuration", map[string]any{"idp_metadata_xml": string(c.idp.Metadata()), "declarations": map[string]bool{"D-1": true, "D-4": true}}, nil)
	c.post("/reports", nil)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			// S-17 has other requests without D-1.
			if code := c.json(http.MethodPost, "/api/configuration", map[string]any{"declarations": map[string]bool{"D-1": i%2 == 0, "D-2": true, "D-4": true, "D-5": true}}, nil); code != http.StatusOK {
				t.Errorf("change: %d", code)
			}
		}
	})
	for _, path := range []string{"/", "/scenarios/S-17", "/report", "/configuration", "/api/scenarios/S-17"} {
		wg.Go(func() {
			for range 15 {
				if code, body, _ := c.do(http.MethodGet, path, "", ""); code != http.StatusOK {
					t.Errorf("%s: %d %s", path, code, body)
				}
			}
		})
	}
	for range 15 {
		var a attempt
		if code := c.json(http.MethodPost, "/api/scenarios/S-06/attempts", nil, &a); code != http.StatusCreated {
			t.Errorf("attempt: %d", code)
			continue
		}
		c.signIn(c.idp, a.Exchanges[0])
		c.json(http.MethodPost, "/api/scenarios/S-17/attempts", nil, nil)
	}
	close(stop)
	wg.Wait()
	var one struct {
		Result suite.ScenarioReport `json:"result"`
	}
	if c.json(http.MethodGet, "/api/scenarios/S-06", nil, &one); one.Result.Attempts != 15 {
		t.Errorf("attempts lost: %d", one.Result.Attempts)
	}
}

// The form is for the report that was open when its page was made, even if another one opens while the form is being sent.
func TestReportOpenedWhileTheFormArrives(t *testing.T) {
	c := fresh(t, false)
	c.send(url.Values{"clock_tolerance": {"30s"}}, string(c.idp.Metadata()))
	c.post("/reports", nil)
	_, page, _ := c.do(http.MethodGet, "/configuration", "", "")

	var b bytes.Buffer
	w := multipart.NewWriter(&b)
	_ = w.WriteField("report", hidden(t, page, "report"))
	_ = w.WriteField("clock_tolerance", "10s")
	_ = w.Close()
	body := &lateBody{r: &b, before: func() { c.post("/reports", nil) }}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, c.base+"/configuration", body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", w.FormDataContentType())
	req.Header.Set("Expect", "100-continue") // so the body is only sent once the server reads it
	client := &http.Client{CheckRedirect: c.http.CheckRedirect, Transport: &http.Transport{ExpectContinueTimeout: time.Minute, DisableKeepAlives: true}}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	answer, _ := io.ReadAll(resp.Body)

	var v configure.View
	c.json(http.MethodGet, "/api/configuration", nil, &v)
	if v.Tolerance != "30s" {
		t.Errorf("the report opened meanwhile got the change: %s", v.Tolerance)
	}
	if resp.StatusCode != http.StatusConflict || !strings.Contains(string(answer), "nothing was saved") || hidden(t, string(answer), "report") != v.Report {
		t.Errorf("%d %s", resp.StatusCode, answer)
	}
}

// lateBody does something before it is read.
type lateBody struct {
	r      io.Reader
	once   sync.Once
	before func()
}

func (b *lateBody) Read(p []byte) (int, error) {
	b.once.Do(b.before)
	return b.r.Read(p)
}
