package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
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

// listening waits until the suite listens or ends. There is no limit, because making the key of the SP may take long.
func listening[T any](t *testing.T, addr string, done <-chan T) {
	t.Helper()
	for {
		if c, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", addr); err == nil {
			_ = c.Close()
			return
		}
		select {
		case <-done:
			t.Fatal("the suite ended")
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// From the configuration file to the report and the exit code, over real HTTP.
func TestServe(t *testing.T) {
	for name, tt := range map[string]struct {
		decide func(*fakeidp.Login)
		code   int
	}{
		"conforming": {nil, exitOK},
		"breach":     {func(l *fakeidp.Login) { l.Assert(suite.PHRID) }, exitNotMet},
	} {
		t.Run(name, func(t *testing.T) {
			l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			addr := l.Addr().String()
			_ = l.Close()
			base, dir := "http://"+addr, t.TempDir()
			idp := fakeidp.New(fakeidp.NewClock(time.Now()), base+"/saml/metadata", base+"/saml/acs")
			idp.Decide = tt.decide
			for f, s := range map[string]string{
				"idp.xml":     string(idp.Metadata()),
				"config.json": fmt.Sprintf(`{"listen":%q,"base_url":%q,"idp_metadata":"idp.xml","declarations":{"D-1":true,"D-4":true}}`, addr, base),
			} {
				if err := os.WriteFile(filepath.Join(dir, f), []byte(s), 0o600); err != nil {
					t.Fatal(err)
				}
			}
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

			client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			listening(t, addr, done)
			resp, err := client.Post(base+"/api/scenarios/S-04/attempts", "application/json", nil)
			if err != nil {
				t.Fatal(err)
			}
			var a struct {
				Exchanges []struct {
					ID       string `json:"id"`
					StartURL string `json:"start_url"`
				} `json:"exchanges"`
			}
			err = json.NewDecoder(resp.Body).Decode(&a)
			_ = resp.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			if resp, err = client.Get(a.Exchanges[0].StartURL); err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			_, msg, relay := idp.SignIn(resp.Header.Get("Location"), []suite.Factor{suite.Password}, 0)
			if resp, err = client.PostForm(base+"/saml/acs", url.Values{"SAMLResponse": {msg}, "RelayState": {relay}}); err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp, err = client.PostForm(base+"/exchanges/"+a.Exchanges[0].ID+"/answers", url.Values{"asked": {"password", "second-factor"}, "completed": {"password"}}); err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			cancel()
			if code := <-done; code != tt.code {
				t.Errorf("exit code %d, want %d", code, tt.code)
			}
			b, err := os.ReadFile(filepath.Join(dir, "report", "report.json"))
			if err != nil {
				t.Fatal(err)
			}
			var rep suite.Report
			if err := json.Unmarshal(b, &rep); err != nil || rep.HasNotMet != (tt.code == exitNotMet) {
				t.Errorf("%v %+v", err, rep.Summary)
			}
			if st, err := os.Stat(filepath.Join(dir, "report", "report.html")); err != nil || st.Size() == 0 || st.Mode().Perm() != 0o600 {
				t.Errorf("report.html: %v", err)
			}
		})
	}
}

func TestServeRefusesBadConfiguration(t *testing.T) {
	if code, err := serve(t.Context(), "missing.json", false); code != exitError || err == nil {
		t.Errorf("%d %v", code, err)
	}
}

func TestServeRefusesAnExposedAddress(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, []byte(`{"listen":"0.0.0.0:0","base_url":"http://localhost","idp_metadata":"missing.xml"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, err := serve(t.Context(), p, false); code != exitError || err == nil || !strings.Contains(err.Error(), "-allow-remote") {
		t.Errorf("%d %v", code, err)
	}
	if _, err := serve(t.Context(), p, true); err == nil || !strings.Contains(err.Error(), "idp_metadata") {
		t.Errorf("allowed, so it goes on to the metadata: %v", err)
	}
}

// The SP can be registered before the first run, which then uses the same key.
func TestPrintMetadata(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.json")
	if err := os.WriteFile(p, []byte(`{"base_url":"http://localhost:8642"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var first, second bytes.Buffer
	for _, b := range []*bytes.Buffer{&first, &second} {
		if code, err := printMetadata(t.Context(), p, b); code != exitOK || err != nil {
			t.Fatalf("%d %v", code, err)
		}
	}
	if first.String() != second.String() || !strings.Contains(first.String(), "http://localhost:8642/saml/acs") || !strings.HasPrefix(first.String(), "<?xml") {
		t.Errorf("%s\n%s", first.String(), second.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "sp-key.pem")); err != nil {
		t.Error(err)
	}
	if code, err := printMetadata(t.Context(), "missing.json", &first); code != exitError || err == nil {
		t.Errorf("%d %v", code, err)
	}
}
