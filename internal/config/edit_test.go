package config

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/fakeidp"
	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/suite"
)

func TestDefault(t *testing.T) {
	dir := t.TempDir()
	c, err := Default(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != "127.0.0.1:8642" || c.Base.String() != "http://localhost:8642" || c.EntityID != "http://localhost:8642/saml/metadata" ||
		c.KeyFile != filepath.Join(dir, "sp-key.pem") || c.RunsDir != filepath.Join(dir, "runs") || c.Allowance != time.Minute || c.IdPMetadata != "" {
		t.Errorf("%+v", c)
	}
	if files, _ := os.ReadDir(dir); len(files) > 0 {
		t.Errorf("nothing is written until there is something to save: %v", files)
	}
}

func fields(t *testing.T, path string) (m map[string]any) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestSaveMakesTheFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	c, err := Default(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Save(Edited{Source: "https://idp.example.org/md", IdPEntityID: "x", Declarations: suite.Declarations{General: true}, Tolerance: 90 * time.Second, SignRequests: true}); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(p); st.Mode().Perm() != 0o600 {
		t.Errorf("%v", st.Mode())
	}
	got, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if got.Listen != c.Listen || got.BaseURL != c.BaseURL || got.IdPMetadata != "https://idp.example.org/md" || got.IdPEntityID != "x" ||
		!got.Declarations.General || got.Allowance != 90*time.Second || !got.SignRequests {
		t.Errorf("%+v", got)
	}
}

func TestSaveKeepsTheOtherFields(t *testing.T) {
	p := write(t, "config.json", `{"listen":"127.0.0.1:1","base_url":"http://a:1/","entity_id":"urn:sp","idp_metadata":"mine.xml","idp_entity_id":"me",
		"key_file":"k.pem","certificate_file":"/abs/c.pem","report_dir":"out","sign_requests":true,"declarations":{"D-2":true}}`)
	mine := filepath.Join(filepath.Dir(p), "mine.xml")
	if err := os.WriteFile(mine, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Save(Edited{KeepMetadata: true, Tolerance: time.Second}); err != nil {
		t.Fatal(err)
	}
	got := fields(t, p)
	for k, want := range map[string]any{"listen": "127.0.0.1:1", "base_url": "http://a:1/", "entity_id": "urn:sp", "idp_metadata": "mine.xml", "idp_entity_id": "me",
		"key_file": "k.pem", "certificate_file": "/abs/c.pem", "report_dir": "out", "clock_tolerance": "1s"} {
		if got[k] != want {
			t.Errorf("%s: %v", k, got[k])
		}
	}
	undo, err := c.Save(Edited{Upload: []byte("uploaded"), Tolerance: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	uploaded := filepath.Join(filepath.Dir(p), UploadedMetadata)
	if b, _ := os.ReadFile(uploaded); string(b) != "uploaded" || fields(t, p)["idp_metadata"] != UploadedMetadata {
		t.Errorf("%s %v", b, fields(t, p))
	}
	if b, _ := os.ReadFile(mine); string(b) != "mine" {
		t.Error("the file of the operator changed")
	}
	if err := undo(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(uploaded); !os.IsNotExist(err) || fields(t, p)["idp_metadata"] != "mine.xml" {
		t.Errorf("undo: %v %v", err, fields(t, p))
	}
}

func TestSaveThatFails(t *testing.T) {
	p := write(t, "config.json", `{"base_url":"http://a","idp_metadata":"`+UploadedMetadata+`"}`)
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	uploaded := filepath.Join(filepath.Dir(p), UploadedMetadata)
	if err := os.WriteFile(uploaded, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(`{"base_url":"http://a","typo":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Save(Edited{Upload: []byte("new")}); err == nil || !strings.Contains(err.Error(), "typo") {
		t.Errorf("a file that the operator is editing is not replaced: %v", err)
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(p, "x"), 0o700); err != nil { // cannot be replaced
		t.Fatal(err)
	}
	if _, err := c.Save(Edited{Upload: []byte("new")}); err == nil {
		t.Error("saved")
	}
	if b, _ := os.ReadFile(uploaded); string(b) != "old" {
		t.Errorf("the metadata changed without the configuration: %s", b)
	}
}

func TestSaveFollowsALink(t *testing.T) {
	p := write(t, "real.json", `{"base_url":"http://a"}`)
	link := filepath.Join(t.TempDir(), "config.json")
	if err := os.Symlink(p, link); err != nil {
		t.Skip(err)
	}
	c, err := Load(link)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Save(Edited{Source: "https://a", Tolerance: time.Second}); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Lstat(link); st.Mode()&os.ModeSymlink == 0 || fields(t, p)["idp_metadata"] != "https://a" {
		t.Error("the link was replaced")
	}
}

func TestParseTolerance(t *testing.T) {
	for s, ok := range map[string]bool{"60s": true, "1m30s": true, "0s": true, "60": false, "-1s": false, "": false, "soon": false, "9000h": false} {
		if _, err := ParseTolerance(s); (err == nil) != ok {
			t.Errorf("%q: %v", s, err)
		}
	}
	if s := FormatTolerance(90 * time.Second); s != "90s" {
		t.Error(s)
	}
	if s := FormatTolerance(1500 * time.Millisecond); s != "1.5s" {
		t.Error(s)
	}
}

func TestParseMetadata(t *testing.T) {
	idp := fakeidp.New(fakeidp.NewClock(time.Now()), "", "")
	one := string(idp.Metadata())
	idp.Entity = "https://two.example.org"
	two := string(idp.Metadata())
	const open, end = `<EntitiesDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata">`, `</EntitiesDescriptor>`
	service := `<EntityDescriptor entityID="https://sp.example.org"><SPSSODescriptor protocolSupportEnumeration="x"/></EntityDescriptor>`
	several := []byte(open + service + one + open + two + end + end)

	_, err := ParseMetadata(several, "")
	many, ok := errors.AsType[*SeveralError](err)
	if !ok || !slices.Equal(many.IdPs, []string{fakeidp.EntityID, "https://two.example.org"}) {
		t.Errorf("%v", err)
	}
	if e, err := ParseMetadata(several, "https://two.example.org"); err != nil || e.EntityID != "https://two.example.org" {
		t.Errorf("%v", err)
	}
	if e, err := ParseMetadata([]byte(open+service+one+end), ""); err != nil || e.EntityID != fakeidp.EntityID {
		t.Errorf("only one is an IdP: %v", err)
	}
	for name, tt := range map[string]struct{ xml, id string }{
		"unknown":  {string(several), "https://three.example.org"},
		"SP":       {strings.Replace(service, "<EntityDescriptor", `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata"`, 1), ""},
		"SP by ID": {string(several), "https://sp.example.org"},
		"HTML":     {"<html><secret-token/></html>", ""},
		"broken":   {"<secret-token><a></b>", ""},
		"empty":    {"", ""},
	} {
		if _, err := ParseMetadata([]byte(tt.xml), tt.id); err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestFetchErrorsHaveNoContent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/loop" {
			http.Redirect(w, r, "/loop", http.StatusFound)
			return
		}
		http.Error(w, "secret", http.StatusForbidden)
	}))
	defer srv.Close()
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0") // not HTTP
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("secret-banner 1.0\r\n"))
			_ = c.Close()
		}
	}()
	for address, want := range map[string]string{
		srv.URL + "/":                    "403",
		srv.URL + "/loop":                "redirects",
		"http://" + l.Addr().String():    "",
		"http://127.0.0.1:1/":            "connect",
		"http://idp.example.org/":        "not https",
		"https://":                       "address",
		"file:///etc/passwd":             "address",
		"idp.xml":                        "address",
		"https://u:secret@[::1]:1/a%zz":  "address",
		"https://nothing.invalid/secre":  "",
		"http://localhost.example.org/x": "not https",
	} {
		if _, err := Fetch(t.Context(), address); err == nil || strings.Contains(err.Error(), "secret") || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", address, err)
		}
	}
}

func TestFetchTimesOut(t *testing.T) {
	stop := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-stop }))
	defer srv.Close()
	defer close(stop)
	defer func(d time.Duration) { fetchTimeout = d }(fetchTimeout)
	fetchTimeout = 50 * time.Millisecond
	if _, err := Fetch(t.Context(), srv.URL); err == nil || !strings.Contains(err.Error(), "in time") {
		t.Errorf("%v", err)
	}
}
