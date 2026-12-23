package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/config"
	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/configure"
	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/fakeidp"
)

func TestLoadWithoutAFile(t *testing.T) {
	t.Chdir(t.TempDir())
	c, err := load("")
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != "127.0.0.1:8642" || c.Base.String() != "http://localhost:8642" {
		t.Errorf("%+v", c)
	}
	if _, err := load("config.json"); err == nil || !strings.Contains(err.Error(), "-config") {
		t.Errorf("a file that was named has to exist: %v", err)
	}
	var b bytes.Buffer
	if code, err := printMetadata(t.Context(), "", &b); code != exitOK || err != nil || !strings.Contains(b.String(), "http://localhost:8642/saml/acs") {
		t.Errorf("%d %v", code, err)
	}
	if err := os.WriteFile("config.json", []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := load(""); err == nil {
		t.Error("a damaged file is not a missing one")
	}
}

func TestRemoteNeedsAWholeConfiguration(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, path := range []string{"", "config.json"} {
		if code, err := serve(t.Context(), path, true); code != exitError || err == nil || !strings.Contains(err.Error(), "config.example.json") {
			t.Errorf("no file: %d %v", code, err)
		}
	}
	if err := os.WriteFile("config.json", []byte(`{"listen":"0.0.0.0:0","base_url":"http://localhost"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, err := serve(t.Context(), "", true); code != exitError || err == nil || !strings.Contains(err.Error(), "idp_metadata") || !strings.Contains(err.Error(), "edit the configuration file") {
		t.Errorf("no IdP: %d %v", code, err)
	}
}

// Without an IdP, the suite starts, and the web configures it for the next run too.
func TestServeAndConfigure(t *testing.T) {
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	path, base := filepath.Join(t.TempDir(), "config.json"), "http://"+addr
	if err := os.WriteFile(path, []byte(`{"listen":"`+addr+`","base_url":"`+base+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	during := func(use func()) {
		t.Helper()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan struct{})
		go func() {
			defer close(done)
			if code, err := serve(ctx, path, false); code != exitOK || err != nil {
				t.Errorf("%d %v", code, err)
			}
		}()
		for range 100 { // until it listens
			if resp, err := http.Get(base + "/api/reports"); err == nil {
				_ = resp.Body.Close()
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		use()
		cancel()
		<-done
	}
	view := func() (v configure.View) {
		resp, err := http.Get(base + "/api/configuration")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		if err := json.NewDecoder(resp.Body).Decode(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	during(func() {
		if v := view(); v.Ready || v.ReadOnly {
			t.Errorf("%+v", v)
		}
		in, _ := json.Marshal(map[string]string{"idp_metadata_xml": string(fakeidp.New(fakeidp.NewClock(time.Now()), "", "").Metadata())})
		resp, err := http.Post(base+"/api/configuration", "application/json", bytes.NewReader(in))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		if b, _ := io.ReadAll(resp.Body); resp.StatusCode != http.StatusOK {
			t.Errorf("%s", b)
		}
	})
	during(func() {
		if v := view(); v.IdP != fakeidp.EntityID || v.File != config.UploadedMetadata {
			t.Errorf("%+v", v)
		}
	})
}
