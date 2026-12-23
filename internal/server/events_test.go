package server

import (
	"bufio"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/suite"
)

// listen opens the stream, and returns what comes in it. The channel is closed at its end.
func listen(ctx context.Context, t *testing.T, base string) <-chan string {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req) //nolint:bodyclose // closed when the stream ends
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "text/event-stream" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("%d %v", resp.StatusCode, resp.Header)
	}
	out := make(chan string, 100)
	go func() {
		defer close(out)
		defer func() { _ = resp.Body.Close() }()
		for s := bufio.NewScanner(resp.Body); s.Scan(); {
			if v, ok := strings.CutPrefix(s.Text(), "data: "); ok {
				out <- v
			}
		}
	}()
	return out
}

func event(t *testing.T, events <-chan string) string {
	t.Helper()
	select {
	case v, ok := <-events:
		if !ok {
			t.Fatal("the stream ended")
		}
		return v
	case <-time.After(5 * time.Second):
		t.Fatal("no event")
	}
	return ""
}

func TestEvents(t *testing.T) {
	c := setup(t)
	events := listen(t.Context(), t, c.base)
	last := event(t, events) // the state at the start, so that a page that was away knows
	changed := func(name string) {
		t.Helper()
		v := event(t, events)
		if v == last {
			t.Errorf("%s: nothing new", name)
		}
		last = v
	}
	c.post("/reports", nil)
	changed("new report")
	var a attempt
	c.json(http.MethodPost, "/api/scenarios/S-03/attempts", nil, &a)
	changed("attempt")
	x := a.Exchanges[0]
	_, _, h := c.do(http.MethodGet, x.StartURL, "", "")
	changed("request")
	_, msg, relay := c.idp.SignIn(h.Get("Location"), x.Complete, 0)
	c.post("/saml/acs", url.Values{"SAMLResponse": {msg}, "RelayState": {relay}})
	changed("response")
	c.json(http.MethodPost, "/api/exchanges/"+x.ID+"/answers", suite.Answers{Asked: x.Complete, Completed: x.Complete}, nil)
	changed("answers")

	again := listen(t.Context(), t, c.base)
	if v := event(t, again); v != last {
		t.Errorf("connected again: %q, want %q", v, last)
	}
	c.reboot()
	if v := event(t, listen(t.Context(), t, c.base)); v == last {
		t.Error("the suite started again, and nothing tells it")
	}
}

type stream struct {
	http.ResponseWriter
	write func()
}

func (s stream) Write(b []byte) (int, error) { s.write(); return s.ResponseWriter.Write(b) }
func (s stream) Unwrap() http.ResponseWriter { return s.ResponseWriter }

func TestEventsHeartbeat(t *testing.T) {
	c := setup(t)
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 4*heartbeat+time.Second)
		defer cancel()
		w := httptest.NewRecorder()
		c.handler().ServeHTTP(w, httptest.NewRequestWithContext(ctx, http.MethodGet, c.base+"/events", nil))
		if n := strings.Count(w.Body.String(), "data: "); n != 5 {
			t.Errorf("%d events in the time of 4 heartbeats", n)
		}
	})
}

// What happens while a client is slow to read is one event for it.
func TestEventsCoalesce(t *testing.T) {
	c := setup(t)
	started, unblock := make(chan struct{}, 10), make(chan struct{})
	ctx, cancel := context.WithCancel(t.Context())
	w, ended := httptest.NewRecorder(), make(chan struct{})
	go func() {
		defer close(ended)
		slow := stream{w, func() { started <- struct{}{}; <-unblock }}
		c.handler().ServeHTTP(slow, httptest.NewRequestWithContext(ctx, http.MethodGet, c.base+"/events", nil))
	}()
	<-started
	for range 5 { // none of them waits for the client
		c.post("/reports", nil)
	}
	close(unblock)
	<-started
	time.Sleep(50 * time.Millisecond)
	cancel()
	<-ended
	seen := slices.Compact(strings.Fields(strings.ReplaceAll(w.Body.String(), "data: ", ""))) // a heartbeat may repeat one
	if len(seen) != 2 || !strings.HasSuffix(seen[1], "-5") {
		t.Errorf("%q, want the first and one for all the changes", seen)
	}
}

// timed serves the suite with short timeouts, and says when each stream ends.
func timed(t *testing.T, c *client) (srv *httptest.Server, ended <-chan struct{}) {
	t.Helper()
	ends := make(chan struct{}, 10)
	srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.handler().ServeHTTP(w, r)
		if r.URL.Path == "/events" {
			ends <- struct{}{}
		}
	}))
	srv.Config.ReadTimeout, srv.Config.WriteTimeout = 200*time.Millisecond, 200*time.Millisecond
	srv.Start()
	t.Cleanup(srv.Close)
	return srv, ends
}

func TestEventsOutliveTheTimeouts(t *testing.T) {
	c := setup(t)
	srv, ended := timed(t, c)
	ctx, cancel := context.WithCancel(t.Context())
	events := listen(ctx, t, srv.URL)
	first := event(t, events)
	time.Sleep(600 * time.Millisecond)
	c.post("/reports", nil)
	if event(t, events) == first {
		t.Error("the change did not arrive")
	}
	cancel()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Error("the stream goes on after its client left")
	}
}

type broken struct{ http.ResponseWriter }

func (broken) Write([]byte) (int, error) { return 0, errors.New("gone") }

func TestEventsEndIfTheClientCannotBeWritten(t *testing.T) {
	c := setup(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.handler().ServeHTTP(broken{httptest.NewRecorder()}, httptest.NewRequestWithContext(t.Context(), http.MethodGet, c.base+"/events", nil))
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("the stream goes on")
	}
}
