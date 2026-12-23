// Package server is the HTTP side of the suite: the endpoints of the SP, the pages for the operator and the JSON API.
package server

import (
	"crypto/rand"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/run"
	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/sp"
	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/suite"
)

const (
	maxResponse = 2 << 20 // of a posted SAMLResponse
	maxBody     = 64 << 10
	csp         = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
)

//go:embed templates/*.html
var files embed.FS

var pages = template.Must(template.New("").Funcs(template.FuncMap{
	"slug": func(o suite.Outcome) string { return strings.ReplaceAll(string(o), " ", "-") },
	"time": func(t time.Time) string {
		if t.IsZero() {
			return "—"
		}
		return t.UTC().Format("2006-01-02 15:04:05 UTC")
	},
	"inc":     func(i int) int { return i + 1 },
	"join":    func(s any) string { return strings.Trim(fmt.Sprint(s), "[]") },
	"factors": func() []suite.Factor { return suite.Factors },
	"has":     func(fs []suite.Factor, f suite.Factor) bool { return slices.Contains(fs, f) },
}).ParseFS(files, "templates/*.html"))

// Save writes the report files and returns their paths.
type Save func(*suite.Report) ([]string, error)

type server struct {
	run  *run.Run
	sp   *sp.SP
	base *url.URL

	saving sync.Mutex
	save   Save
}

// New returns the handler of the suite.
func New(r *run.Run, s *sp.SP, base *url.URL, listen string, save Save) http.Handler {
	h := &server{run: r, sp: s, base: base, save: save}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /saml/metadata", h.metadata)
	mux.HandleFunc("GET /start/{id}", h.start)

	mux.HandleFunc("GET /{$}", h.index)
	mux.HandleFunc("GET /scenarios/{id}", h.scenario)
	mux.HandleFunc("POST /scenarios/{id}/attempts", h.newAttempt)
	mux.HandleFunc("POST /exchanges/{id}/answers", h.answerForm)
	mux.HandleFunc("POST /exchanges/{id}/restart", h.restartForm)
	mux.HandleFunc("GET /report", h.report)

	mux.HandleFunc("GET /api/scenarios", h.apiScenarios)
	mux.HandleFunc("POST /api/scenarios/{id}/attempts", h.apiNewAttempt)
	mux.HandleFunc("GET /api/exchanges/{id}", h.apiExchange)
	mux.HandleFunc("POST /api/exchanges/{id}/answers", h.apiAnswers)
	mux.HandleFunc("POST /api/exchanges/{id}/restart", h.apiRestart)
	mux.HandleFunc("GET /api/scenarios/{id}", h.apiScenario)
	mux.HandleFunc("GET /api/report", h.apiReport)
	mux.HandleFunc("POST /api/report", h.apiSave)
	mux.HandleFunc("POST /api/reset", h.apiReset)

	outer := http.NewServeMux()
	outer.HandleFunc("POST /saml/acs", h.acs) // comes from the IdP, so from another origin
	outer.Handle("/", http.NewCrossOriginProtection().Handler(mux))
	return h.guard(outer, listen)
}

// guard only answers to its own names, against DNS rebinding, and sets the security headers.
func (h *server) guard(next http.Handler, listen string) http.Handler {
	listenHost, _, _ := net.SplitHostPort(listen)
	own := []string{h.base.Hostname(), listenHost, "localhost", "127.0.0.1", "::1"}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := url.URL{Host: r.Host}
		if name := u.Hostname(); name == "" || !slices.Contains(own, name) {
			http.Error(w, "unknown host", http.StatusMisdirectedRequest)
			return
		}
		w.Header().Set("Content-Security-Policy", csp)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func (h *server) metadata(w http.ResponseWriter, _ *http.Request) {
	b, err := h.sp.Metadata()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml")
	_, _ = w.Write(b)
}

func (h *server) start(w http.ResponseWriter, r *http.Request) {
	if strings.Contains(r.Header.Get("Sec-Purpose"), "prefetch") { // the user has not opened it yet
		http.Error(w, "not available ahead of time", http.StatusServiceUnavailable)
		return
	}
	req, err := h.run.Begin(r.PathValue("id"))
	if err != nil {
		h.fail(w, err)
		return
	}
	if req.Redirect != "" {
		http.Redirect(w, r, req.Redirect, http.StatusFound)
		return
	}
	nonce := rand.Text()
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+nonce+"'; base-uri 'none'; frame-ancestors 'none'")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(append([]byte("<!DOCTYPE html><title>Sending the request</title>"), req.Form(nonce)...))
}

func (h *server) acs(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxResponse)
	if err := r.ParseForm(); err != nil {
		code := http.StatusBadRequest
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			code = http.StatusRequestEntityTooLarge
		}
		h.message(w, code, "The response could not be read", err.Error(), "")
		return
	}
	id, refusal, err := h.run.Receive(r.PostForm.Get("RelayState"), r.PostForm.Get("SAMLResponse"))
	if err != nil {
		h.fail(w, err)
		return
	}
	if refusal != "" {
		h.message(w, http.StatusBadRequest, "Response refused", refusal+". The exchange is still open: it waits for a valid response.", id)
		return
	}
	h.message(w, http.StatusOK, "Response recorded", "Now answer the questions of the scenario.", id)
}

func status(err error) int {
	_, wait := errors.AsType[*run.WaitError](err)
	switch {
	case wait:
		return http.StatusTooEarly
	case errors.Is(err, run.ErrNotFound):
		return http.StatusNotFound
	case errors.Is(err, run.ErrState):
		return http.StatusConflict
	case errors.Is(err, run.ErrInput):
		return http.StatusBadRequest
	}
	return http.StatusInternalServerError
}

func (h *server) fail(w http.ResponseWriter, err error) {
	if wait, ok := errors.AsType[*run.WaitError](err); ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Left.Seconds()))))
	}
	h.message(w, status(err), "Not possible", err.Error(), "")
}

func render(w http.ResponseWriter, code int, name string, data any) {
	var b strings.Builder
	if err := pages.ExecuteTemplate(&b, name, data); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	_, _ = io.WriteString(w, b.String())
}

func (h *server) message(w http.ResponseWriter, code int, title, text, scenario string) {
	render(w, code, "message.html", map[string]string{"Title": title, "Text": text, "Scenario": scenario})
}

// WriteReport writes the readable report.
func WriteReport(w io.Writer, r *suite.Report) error {
	return pages.ExecuteTemplate(w, "report.html", r)
}

func (h *server) index(w http.ResponseWriter, _ *http.Request) {
	render(w, http.StatusOK, "index.html", h.run.Report())
}

func (h *server) report(w http.ResponseWriter, _ *http.Request) {
	render(w, http.StatusOK, "report.html", h.run.Report())
}

func (h *server) startURL(id string) string { return h.base.JoinPath("start", id).String() }

type exchangeView struct {
	ID         string         `json:"id"`
	StartURL   string         `json:"start_url"`
	State      string         `json:"state"`
	Request    suite.Request  `json:"request"`
	ForceAuthn bool           `json:"force_authn"`
	Complete   []suite.Factor `json:"complete"`                // what to complete if the IdP asks for it
	Pause      float64        `json:"pause_seconds,omitempty"` // between the two factors
	Wait       float64        `json:"wait_seconds,omitempty"`  // since the previous response
	NotBefore  *time.Time     `json:"not_before,omitempty"`    // known once there is a previous response

	X *suite.Exchange `json:"-"`
}

func (h *server) view(sc *suite.Scenario, i int, id string) (exchangeView, error) {
	x, from, err := h.run.Exchange(id)
	if err != nil {
		return exchangeView{}, err
	}
	step := sc.Steps[i]
	v := exchangeView{ID: id, StartURL: h.startURL(id), State: state(x), Request: x.Request, ForceAuthn: x.ForceAuthn, Complete: step.Do, X: x,
		Wait: step.MinWait(h.run.Settings()).Seconds()}
	if step.Pause {
		v.Pause = h.run.Settings().Wait().Seconds()
	}
	if !from.IsZero() {
		v.NotBefore = &from
	}
	return v, nil
}

func state(x *suite.Exchange) string {
	switch {
	case x.Response != nil && x.Response.Refusal != "":
		return "refused"
	case x.Response != nil:
		return "received"
	case x.Answers.Abandoned():
		return "abandoned"
	case !x.Sent.IsZero():
		return "waiting"
	}
	return "not started"
}

type scenarioView struct {
	ID            string   `json:"id"`
	Title         string   `json:"title"`
	Covers        []string `json:"covers"`
	Preconditions string   `json:"preconditions"`
	Browser       string   `json:"browser"`
	User          string   `json:"user,omitempty"`
	Missing       []string `json:"missing_declarations"`
	Exchanges     int      `json:"exchanges"`
}

func (h *server) describe(s *suite.Scenario) (*suite.Scenario, scenarioView) {
	sc, missing := s.For(h.run.Settings().Declarations)
	plain := strings.NewReplacer("*W*", h.run.Settings().Wait().String(), "`", "").Replace
	return sc, scenarioView{
		ID: sc.ID, Title: sc.Title, Covers: sc.Covers, Preconditions: plain(sc.Preconditions), Browser: plain(sc.Browser),
		User: sc.User, Missing: append([]string{}, missing...), Exchanges: len(sc.Steps),
	}
}

func (h *server) scenario(w http.ResponseWriter, r *http.Request) {
	found := suite.Find(r.PathValue("id"))
	if found == nil {
		h.fail(w, run.ErrNotFound)
		return
	}
	sc, v := h.describe(found)
	rep := h.run.Report()
	i := slices.IndexFunc(rep.Scenarios, func(s suite.ScenarioReport) bool { return s.ID == sc.ID })
	var xs []exchangeView
	for n, x := range rep.Scenarios[i].Exchanges {
		e, err := h.view(sc, n, x.ID)
		if err != nil {
			h.fail(w, err)
			return
		}
		xs = append(xs, e)
	}
	render(w, http.StatusOK, "scenario.html", map[string]any{"S": v, "Exchanges": xs, "Result": rep.Scenarios[i]})
}

func (h *server) newAttempt(w http.ResponseWriter, r *http.Request) {
	a, err := h.run.Start(r.PathValue("id"))
	if err != nil {
		h.fail(w, err)
		return
	}
	http.Redirect(w, r, "/scenarios/"+a.Scenario, http.StatusSeeOther)
}

func (h *server) answerForm(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	if err := r.ParseForm(); err != nil {
		h.message(w, http.StatusBadRequest, "Not possible", err.Error(), "")
		return
	}
	a := suite.Answers{Asked: []suite.Factor{}, Choice: r.PostForm.Get("choice") != ""}
	for _, f := range r.PostForm["asked"] {
		a.Asked = append(a.Asked, suite.Factor(f))
	}
	for _, f := range r.PostForm["completed"] {
		a.Completed = append(a.Completed, suite.Factor(f))
	}
	yes, no := true, false
	switch r.PostForm.Get("q2") {
	case "trying":
		a.StillTrying = &yes
	case "way":
		a.StillTrying, a.WayOut = &no, &yes
	case "stranded":
		a.StillTrying, a.WayOut = &no, &no
	}
	if err := h.run.Answer(r.PathValue("id"), a); err != nil {
		h.fail(w, err)
		return
	}
	back(w, r)
}

func (h *server) restartForm(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	if err := h.run.Restart(r.PathValue("id")); err != nil {
		h.fail(w, err)
		return
	}
	back(w, r)
}

// back returns to the page of the scenario in the form.
func back(w http.ResponseWriter, r *http.Request) {
	back := suite.Find(r.PostFormValue("scenario"))
	if back == nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/scenarios/"+back.ID, http.StatusSeeOther)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	e := json.NewEncoder(w)
	e.SetIndent("", "  ")
	_ = e.Encode(v)
}

func apiFail(w http.ResponseWriter, err error) {
	writeJSON(w, status(err), map[string]string{"error": err.Error()})
}

func (h *server) apiScenarios(w http.ResponseWriter, _ *http.Request) {
	out := []scenarioView{}
	for _, s := range suite.Scenarios {
		_, v := h.describe(s)
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *server) apiNewAttempt(w http.ResponseWriter, r *http.Request) {
	a, err := h.run.Start(r.PathValue("id"))
	if err != nil {
		apiFail(w, err)
		return
	}
	sc, _ := h.describe(suite.Find(a.Scenario))
	xs := []exchangeView{}
	for i, x := range a.Exchanges {
		v, err := h.view(sc, i, x.ID)
		if err != nil {
			apiFail(w, err)
			return
		}
		xs = append(xs, v)
	}
	writeJSON(w, http.StatusCreated, map[string]any{"scenario": a.Scenario, "exchanges": xs})
}

func (h *server) apiExchange(w http.ResponseWriter, r *http.Request) {
	x, from, err := h.run.Exchange(r.PathValue("id"))
	if err != nil {
		apiFail(w, err)
		return
	}
	out := map[string]any{"state": state(x), "exchange": x}
	if !from.IsZero() {
		out["not_before"] = from
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *server) apiAnswers(w http.ResponseWriter, r *http.Request) {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	d.DisallowUnknownFields()
	var a suite.Answers
	if err := d.Decode(&a); err != nil {
		apiFail(w, fmt.Errorf("%w: %w", run.ErrInput, err))
		return
	}
	if err := h.run.Answer(r.PathValue("id"), a); err != nil {
		apiFail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *server) apiRestart(w http.ResponseWriter, r *http.Request) {
	if err := h.run.Restart(r.PathValue("id")); err != nil {
		apiFail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *server) apiScenario(w http.ResponseWriter, r *http.Request) {
	s := suite.Find(r.PathValue("id"))
	if s == nil {
		apiFail(w, fmt.Errorf("scenario: %w", run.ErrNotFound))
		return
	}
	_, v := h.describe(s)
	rep := h.run.Report()
	i := slices.IndexFunc(rep.Scenarios, func(x suite.ScenarioReport) bool { return x.ID == s.ID })
	writeJSON(w, http.StatusOK, map[string]any{"scenario": v, "result": rep.Scenarios[i]})
}

func (h *server) apiSave(w http.ResponseWriter, _ *http.Request) {
	h.saving.Lock()
	defer h.saving.Unlock()
	rep := h.run.Report()
	paths, err := h.save(rep)
	if err != nil {
		apiFail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"files": paths, "has_not_met": rep.HasNotMet, "summary": rep.Summary})
}

func (h *server) apiReset(w http.ResponseWriter, _ *http.Request) {
	if err := h.run.Reset(); err != nil {
		apiFail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *server) apiReport(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, h.run.Report())
}
