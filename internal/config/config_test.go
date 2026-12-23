package config

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/fakeidp"
)

func write(t *testing.T, name, s string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoad(t *testing.T) {
	p := write(t, "c.json", `{"base_url":"http://localhost:8080/","idp_metadata":"idp.xml","declarations":{"D-1":true}}`)
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.EntityID != "http://localhost:8080/saml/metadata" || c.Allowance != time.Minute || !c.Declarations.General || c.Declarations.PHR ||
		c.IdPMetadata != filepath.Join(filepath.Dir(p), "idp.xml") || c.RunsDir != filepath.Join(filepath.Dir(p), "runs") {
		t.Errorf("%+v", c)
	}
}

func TestExposed(t *testing.T) {
	for listen, want := range map[string]bool{
		"127.0.0.1:80": false, "[::1]:80": false, "localhost:80": false,
		":80": true, "0.0.0.0:80": true, "[::]:80": true, "192.0.2.1:80": true, "sp.example.org:80": true, "nonsense": true,
	} {
		if c := (&Config{Listen: listen}); c.Exposed() != want {
			t.Errorf("%s: %v", listen, !want)
		}
	}
}

func TestExampleLoads(t *testing.T) {
	if _, err := Load("../../config.example.json"); err != nil {
		t.Error(err)
	}
}

func TestLoadRefuses(t *testing.T) {
	for want, s := range map[string]string{
		"unknown field":   `{"base_url":"http://a","idp_metadata":"x","D-1":true}`,
		"base_url":        `{"base_url":"http://a/path","idp_metadata":"x"}`,
		"clock_tolerance": `{"base_url":"http://a","idp_metadata":"x","clock_tolerance":"60"}`,
	} {
		if _, err := Load(write(t, "c.json", s)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", want, err)
		}
	}
}

// The SP can be registered before there is any metadata of the IdP.
func TestNoMetadataYet(t *testing.T) {
	c, err := Load(write(t, "c.json", `{"base_url":"http://a"}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Metadata(t.Context()); err == nil || !strings.Contains(err.Error(), "idp_metadata: missing") {
		t.Errorf("%v", err)
	}
}

func TestPathsAreAbsolute(t *testing.T) {
	t.Chdir(filepath.Dir(write(t, "c.json", `{"base_url":"http://a","idp_metadata":"idp.xml"}`)))
	c, err := Load("c.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{c.KeyFile, c.CertFile, c.ReportDir, c.IdPMetadata} {
		if !filepath.IsAbs(p) {
			t.Error(p)
		}
	}
}

func TestMetadata(t *testing.T) {
	md := string(fakeidp.New(fakeidp.NewClock(time.Now()), "", "").Metadata())
	c := &Config{IdPMetadata: write(t, "idp.xml", md)}
	if e, err := c.Metadata(t.Context()); err != nil || e.EntityID != fakeidp.EntityID {
		t.Errorf("file: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			_, _ = w.Write([]byte(md))
		case "/away":
			http.Redirect(w, r, "http://idp.example.org/", http.StatusFound)
		case "/big":
			_, _ = w.Write(make([]byte, MaxMetadata+2))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	for path, want := range map[string]string{"/ok": "", "/away": "not https", "/big": "larger", "/none": "404"} {
		c.IdPMetadata = srv.URL + path
		_, err := c.Metadata(t.Context())
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%s: %v", path, err)
		}
	}
	c.IdPMetadata = "http://idp.example.org/metadata"
	if _, err := c.Metadata(t.Context()); err == nil || !strings.Contains(err.Error(), "not https") {
		t.Errorf("plain http: %v", err)
	}
}

func TestKeyPair(t *testing.T) {
	dir := t.TempDir()
	c := &Config{KeyFile: filepath.Join(dir, "k.pem"), CertFile: filepath.Join(dir, "c.pem")}
	k1, _, err := c.KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(c.KeyFile); st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", st.Mode())
	}
	k2, _, err := c.KeyPair()
	if err != nil || !k1.Equal(k2) {
		t.Errorf("the key is not kept: %v", err)
	}
	if err := os.Remove(c.CertFile); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.KeyPair(); err == nil {
		t.Error("a key without its certificate must not be replaced")
	}
}
