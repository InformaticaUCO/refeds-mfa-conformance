package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/fakeidp"
	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/suite"
)

// The suite stops with a login under way, and the report goes on in the next run.
func TestServeStopAndContinue(t *testing.T) {
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	base, dir := "http://"+addr, t.TempDir()
	idp := fakeidp.New(fakeidp.NewClock(time.Now()), base+"/saml/metadata", base+"/saml/acs")
	idp.Decide = func(l *fakeidp.Login) { l.Assert(suite.PHRID) }
	for f, s := range map[string]string{
		"idp.xml":     string(idp.Metadata()),
		"config.json": fmt.Sprintf(`{"listen":%q,"base_url":%q,"idp_metadata":"idp.xml"}`, addr, base),
	} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	read := func(method, target string, form url.Values) (int, string, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, target, strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		if form != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b), resp.Header.Get("Location")
	}
	run := func(want int, use func()) {
		t.Helper()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan int, 1)
		go func() {
			code, err := serve(ctx, filepath.Join(dir, "config.json"), false)
			if err != nil {
				t.Error(err)
			}
			done <- code
		}()
		for range 100 { // until it listens
			if resp, err := client.Get(base + "/api/reports"); err == nil {
				_ = resp.Body.Close()
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		use()
		cancel()
		if code := <-done; code != want {
			t.Errorf("exit code %d, want %d", code, want)
		}
	}
	written := filepath.Join(dir, "report", "report.json")

	run(exitOK, func() {})
	if _, err := os.Stat(written); !os.IsNotExist(err) {
		t.Errorf("no report was open, but there is one: %v", err)
	}

	var a struct {
		Exchanges []struct {
			ID       string `json:"id"`
			StartURL string `json:"start_url"`
		} `json:"exchanges"`
	}
	var response url.Values
	run(exitOK, func() {
		_, body, _ := read(http.MethodPost, base+"/api/scenarios/S-04/attempts", nil)
		if err := json.Unmarshal([]byte(body), &a); err != nil {
			t.Fatal(err)
		}
		_, _, location := read(http.MethodGet, a.Exchanges[0].StartURL, nil)
		_, msg, relay := idp.SignIn(location, []suite.Factor{suite.Password}, 0)
		response = url.Values{"SAMLResponse": {msg}, "RelayState": {relay}}
	})
	files, err := filepath.Glob(filepath.Join(dir, "runs", "*.json"))
	if err != nil || len(files) != 1 {
		t.Fatalf("%v %v", files, err)
	}
	id := strings.TrimSuffix(filepath.Base(files[0]), ".json")

	run(exitNotMet, func() {
		if code, body, _ := read(http.MethodPost, base+"/saml/acs", response); code != http.StatusConflict || !strings.Contains(body, id) {
			t.Errorf("before continuing: %d %s", code, body)
		}
		if code, body, _ := read(http.MethodPost, base+"/reports/"+id+"/continue", nil); code != http.StatusSeeOther {
			t.Fatalf("continue: %d %s", code, body)
		}
		if code, body, _ := read(http.MethodPost, base+"/saml/acs", response); code != http.StatusOK {
			t.Fatalf("after continuing: %d %s", code, body)
		}
		read(http.MethodPost, base+"/exchanges/"+a.Exchanges[0].ID+"/answers", url.Values{"asked": {"password", "second-factor"}, "completed": {"password"}})
	})
	before, err := os.ReadFile(written)
	if err != nil {
		t.Fatal(err)
	}
	var rep suite.Report
	if err := json.Unmarshal(before, &rep); err != nil || !rep.HasNotMet {
		t.Errorf("%v %+v", err, rep.Summary)
	}

	run(exitOK, func() {})
	if after, _ := os.ReadFile(written); string(after) != string(before) {
		t.Error("a run without an open report overwrote the last one")
	}
}
