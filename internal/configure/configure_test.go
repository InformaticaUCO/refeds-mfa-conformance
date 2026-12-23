package configure

import (
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/config"
	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/fakeidp"
	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/run"
	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/sp"
	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/suite"
)

const otherIdP = "https://other.example.org/idp"

func metadata(entities ...string) string {
	idp := fakeidp.New(fakeidp.NewClock(time.Now()), "", "")
	var all string
	for _, e := range entities {
		idp.Entity = e
		all += string(idp.Metadata())
	}
	if len(entities) == 1 {
		return all
	}
	return `<EntitiesDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata">` + all + `</EntitiesDescriptor>`
}

// start the suite in dir, as main does.
func start(t *testing.T, dir string) (*Configuration, *run.Reports) {
	t.Helper()
	path := filepath.Join(dir, "config.json")
	c, err := config.Load(path)
	if errors.Is(err, os.ErrNotExist) {
		c, err = config.Default(path)
	}
	if err != nil {
		t.Fatal(err)
	}
	key, cert := fakeidp.Pair("sp")
	o := sp.Options{EntityID: c.EntityID, ACS: *c.Base.JoinPath("saml", "acs"), Key: key, Certificate: cert, SignRequests: c.SignRequests}
	if c.IdPMetadata != "" {
		if o.IdP, err = c.Metadata(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	s, err := sp.New(o)
	if err != nil {
		t.Fatal(err)
	}
	rs := run.NewReports(c.RunsDir, run.Setup{Settings: suite.Settings{Declarations: c.Declarations, Tolerance: c.Allowance}, SP: s, Source: c.MetadataURL()}, time.Now)
	return New(c, rs, false), rs
}

func ptr[T any](v T) *T { return &v }

func apply(t *testing.T, c *Configuration, e Edit) string {
	t.Helper()
	closed, err := c.Apply(t.Context(), e)
	if err != nil {
		t.Fatal(err)
	}
	return closed
}

func file(t *testing.T, dir, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestFromNothing(t *testing.T) {
	dir := t.TempDir()
	c, rs := start(t, dir)
	if v := c.View(); v.Ready || v.ReadOnly || v.Tolerance != "60s" || v.Fixed.BaseURL != "http://localhost:8642" {
		t.Errorf("%+v", v)
	}
	apply(t, c, Edit{XML: ptr(metadata(fakeidp.EntityID)), Declarations: &suite.Declarations{General: true, UserG: true}, Tolerance: ptr("30s"), SignRequests: ptr(true)})
	v := c.View()
	if !v.Ready || v.IdP != fakeidp.EntityID || !v.Declarations.General || v.Tolerance != "30s" || !v.SignRequests || v.Metadata != "" || v.File != config.UploadedMetadata {
		t.Errorf("%+v", v)
	}
	if _, _, err := rs.Start("S-04"); err != nil {
		t.Errorf("applied without a restart: %v", err)
	}
	c, _ = start(t, dir)
	if again := c.View(); again.IdP != v.IdP || again.Declarations != v.Declarations || again.Tolerance != v.Tolerance || !again.SignRequests {
		t.Errorf("after a restart: %+v", again)
	}
}

func TestInvalidFields(t *testing.T) {
	dir := t.TempDir()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/away":
			http.Redirect(w, r, "http://idp.example.org/", http.StatusFound)
		case "/big":
			_, _ = w.Write(make([]byte, config.MaxMetadata+1))
		case "/html":
			_, _ = w.Write([]byte("<html>secret</html>"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c, _ := start(t, dir)
	good := ptr(metadata(fakeidp.EntityID))
	refused := func(name string, e Edit, want map[string]string) {
		t.Helper()
		before := c.View()
		_, err := c.Apply(t.Context(), e)
		bad, ok := errors.AsType[*InvalidError](err)
		if !ok || !slices.Equal(slices.Sorted(maps.Keys(bad.Fields)), slices.Sorted(maps.Keys(want))) {
			t.Errorf("%s: %v", name, err)
			return
		}
		for f, s := range want {
			if !strings.Contains(bad.Fields[f], s) || strings.Contains(bad.Fields[f], "secret") {
				t.Errorf("%s: %s: %s", name, f, bad.Fields[f])
			}
		}
		if c.View() != before {
			t.Errorf("%s: the configuration changed", name)
		}
	}
	refused("nothing", Edit{}, map[string]string{"idp_metadata": "missing"})
	refused("all", Edit{Metadata: ptr("http://idp.example.org/"), Tolerance: ptr("60")}, map[string]string{"idp_metadata": "not https", "clock_tolerance": "duration"})
	refused("path", Edit{Metadata: ptr("/etc/passwd")}, map[string]string{"idp_metadata": "https"})
	refused("both", Edit{Metadata: ptr(srv.URL), XML: good}, map[string]string{"idp_metadata": "not both"})
	refused("unreachable", Edit{Metadata: ptr("http://127.0.0.1:1/")}, map[string]string{"idp_metadata": "connect"})
	refused("redirected", Edit{Metadata: ptr(srv.URL + "/away")}, map[string]string{"idp_metadata": "not https"})
	refused("oversized", Edit{Metadata: ptr(srv.URL + "/big")}, map[string]string{"idp_metadata": "larger"})
	refused("oversized upload", Edit{XML: ptr(strings.Repeat(" ", config.MaxMetadata+1))}, map[string]string{"idp_metadata": "larger"})
	refused("no metadata", Edit{Metadata: ptr(srv.URL + "/html")}, map[string]string{"idp_metadata": "not valid SAML"})
	refused("404", Edit{Metadata: ptr(srv.URL + "/none")}, map[string]string{"idp_metadata": "404"})
	refused("no certificate", Edit{XML: ptr(strings.ReplaceAll(*good, "KeyDescriptor", "Nothing"))}, map[string]string{"idp_metadata": "signing certificate"})
	refused("other entity", Edit{XML: good, EntityID: ptr("urn:x")}, map[string]string{"idp_entity_id": "urn:x"})
	refused("several", Edit{XML: ptr(metadata(fakeidp.EntityID, otherIdP))}, map[string]string{"idp_entity_id": "choose"})
	if files, _ := os.ReadDir(dir); len(files) > 0 {
		t.Errorf("something was written: %v", files)
	}

	_, err := c.Apply(t.Context(), Edit{XML: ptr(metadata(fakeidp.EntityID, otherIdP))})
	if bad, ok := errors.AsType[*InvalidError](err); !ok || !slices.Equal(bad.IdPs, []string{fakeidp.EntityID, otherIdP}) {
		t.Errorf("%v", err)
	}
	apply(t, c, Edit{XML: ptr(metadata(fakeidp.EntityID, otherIdP)), EntityID: ptr(otherIdP)})
	if v := c.View(); v.IdP != otherIdP {
		t.Errorf("%+v", v)
	}
	apply(t, c, Edit{EntityID: ptr(fakeidp.EntityID)}) // the other one of the same file
	if v := c.View(); v.IdP != fakeidp.EntityID || v.File != config.UploadedMetadata {
		t.Errorf("%+v", v)
	}
	if again, _ := start(t, dir); again.View().IdP != fakeidp.EntityID {
		t.Error("after a restart")
	}
}

// Without a new address, the metadata is not fetched again: the IdP may be down.
func TestMetadataIsFetchedOnlyWhenAsked(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(metadata(fakeidp.EntityID)))
	}))
	defer srv.Close()
	dir := t.TempDir()
	c, _ := start(t, dir)
	apply(t, c, Edit{Metadata: ptr(srv.URL)})
	apply(t, c, Edit{Tolerance: ptr("5s")})
	if hits.Load() != 1 || c.View().Metadata != srv.URL {
		t.Errorf("%d %+v", hits.Load(), c.View())
	}
	apply(t, c, Edit{Metadata: ptr(srv.URL)})
	if hits.Load() != 2 {
		t.Error("asked for, but not fetched")
	}
	if s := file(t, dir, "config.json"); !strings.Contains(s, srv.URL) || !strings.Contains(s, `"5s"`) {
		t.Error(s)
	}
}

func TestChangeDuringAReport(t *testing.T) {
	dir := t.TempDir()
	c, rs := start(t, dir)
	apply(t, c, Edit{XML: ptr(metadata(fakeidp.EntityID)), Declarations: &suite.Declarations{General: true, UserG: true}})
	r, _, err := rs.Start("S-04")
	if err != nil {
		t.Fatal(err)
	}
	if closed := apply(t, c, Edit{Declarations: &suite.Declarations{PHR: true, UserP: true}}); closed != "" {
		t.Errorf("closed %s", closed)
	}
	now, open := rs.Current()
	if !open || now.ID() != r.ID() || !now.Settings().Declarations.PHR || c.View().Report != r.ID() {
		t.Error("not applied to the open report")
	}
	if closed := apply(t, c, Edit{XML: ptr(metadata(otherIdP))}); closed != r.ID() {
		t.Errorf("a report of another IdP: %q", closed)
	}
	if _, open := rs.Current(); open {
		t.Error("the report goes on with another IdP")
	}

	// The configuration is that of the open report, even if the last one is of another IdP.
	if _, err := rs.Continue(r.ID()); err != nil {
		t.Fatal(err)
	}
	v := c.View()
	if v.IdP != fakeidp.EntityID || v.Last != otherIdP || v.Report != r.ID() || !strings.Contains(file(t, dir, "config.json"), otherIdP) {
		t.Errorf("%+v", v)
	}
	if closed := apply(t, c, Edit{Tolerance: ptr("10s")}); closed != "" {
		t.Errorf("closed %s", closed)
	}
	if v := c.View(); v.Last != "" || v.Tolerance != "10s" {
		t.Errorf("%+v", v)
	}
	again, _ := start(t, dir)
	if v := again.View(); v.IdP != fakeidp.EntityID || v.Tolerance != "10s" || !v.Declarations.PHR {
		t.Errorf("the file did not follow: %+v", v)
	}
}

func TestFailedWrite(t *testing.T) {
	dir := t.TempDir()
	c, rs := start(t, dir)
	apply(t, c, Edit{XML: ptr(metadata(fakeidp.EntityID))})
	if _, _, err := rs.Start("S-06"); err != nil {
		t.Fatal(err)
	}
	before, saved, md := c.View(), file(t, dir, "config.json"), file(t, dir, config.UploadedMetadata)

	// The report cannot be written, once the file has been.
	runs := filepath.Join(dir, "runs")
	if err := os.Rename(runs, runs+"-moved"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(runs, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	renewed := strings.Replace(metadata(fakeidp.EntityID), "/error", "/other", 1)
	if _, err := c.Apply(t.Context(), Edit{XML: &renewed, Tolerance: ptr("1s")}); err == nil {
		t.Error("report: saved")
	}
	if c.View() != before || file(t, dir, "config.json") != saved || file(t, dir, config.UploadedMetadata) != md {
		t.Error("report: something changed")
	}

	// The file itself cannot be written.
	if err := os.Remove(filepath.Join(dir, "config.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "config.json", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Apply(t.Context(), Edit{Tolerance: ptr("1s")}); err == nil {
		t.Error("file: saved")
	}
	if c.View() != before {
		t.Error("file: the configuration changed")
	}
}

func TestReadOnly(t *testing.T) {
	dir := t.TempDir()
	c, rs := start(t, dir)
	c = New(c.file, rs, true)
	if _, err := c.Apply(t.Context(), Edit{XML: ptr(metadata(fakeidp.EntityID))}); !errors.Is(err, ErrReadOnly) {
		t.Errorf("%v", err)
	}
	if files, _ := os.ReadDir(dir); len(files) > 0 || !c.View().ReadOnly {
		t.Errorf("%v", files)
	}
}

func TestViewHidesSecrets(t *testing.T) {
	c, rs := start(t, t.TempDir())
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(metadata(fakeidp.EntityID))) }))
	defer srv.Close()
	apply(t, c, Edit{Metadata: ptr(strings.Replace(srv.URL, "http://", "http://user:hunter2@", 1))})
	b, err := json.Marshal(c.View())
	if err != nil || strings.Contains(string(b), "hunter2") || strings.Contains(string(b), "PRIVATE") {
		t.Errorf("%v %s", err, b)
	}
	apply(t, c, Edit{Metadata: ptr(c.View().Metadata)})
	if s, _ := rs.Setup(); !strings.Contains(s.Source, "hunter2") {
		t.Error("the address lost its password")
	}
}
