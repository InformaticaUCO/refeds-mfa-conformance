package main

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/fakeidp"
)

// Pages that follow the run do not delay its end nor the report.
func TestStopWithOpenPages(t *testing.T) {
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	base, dir := "http://"+addr, t.TempDir()
	idp := fakeidp.New(fakeidp.NewClock(time.Now()), base+"/saml/metadata", base+"/saml/acs")
	for f, s := range map[string]string{
		"idp.xml":     string(idp.Metadata()),
		"config.json": fmt.Sprintf(`{"listen":%q,"base_url":%q,"idp_metadata":"idp.xml"}`, addr, base),
	} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := serve(ctx, filepath.Join(dir, "config.json"), false)
		done <- err
	}()
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}} // an unused connection would delay Shutdown too
	var resp *http.Response
	for range 100 { // until it listens
		if resp, err = client.Post(base+"/api/reports", "application/json", nil); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	for range 3 {
		resp, err := client.Get(base + "/events")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		if _, err := bufio.NewReader(resp.Body).ReadString('\n'); err != nil {
			t.Fatal(err)
		}
	}
	start := time.Now()
	cancel()
	select {
	case err := <-done:
		if d := time.Since(start); err != nil || d > 3*time.Second {
			t.Errorf("it took %v: %v", d, err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("it does not stop")
	}
	if _, err := os.Stat(filepath.Join(dir, "report", "report.html")); err != nil {
		t.Error(err)
	}
}
