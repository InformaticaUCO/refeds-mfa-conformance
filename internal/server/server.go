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

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/configure"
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
}).Funcs(viewFuncs).ParseFS(files, "templates/*.html"))

// Save writes the report files and returns their paths.
type Save func(*suite.Report) ([]string, error)

type server struct {
	reports *run.Reports
	config  *configure.Configuration
	base    *url.URL
	upload  keptUpload

	saving sync.Mutex
	save   Save
}

// New returns the handler of the suite.
func New(rs *run.Reports, c *configure.Configuration, base *url.URL, listen string, save Save) http.Handler {
	h := &server{reports: rs, config: c, base: base, save: save}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /saml/metadata", h.metadata)
	mux.HandleFunc("GET /start/{id}", h.start)

	mux.HandleFunc("GET /{$}", h.index)
	mux.HandleFunc("POST /reports", h.newReport)
	mux.HandleFunc("POST /reports/{id}/continue", h.continueReport)
	mux.HandleFunc("GET /scenarios/{id}", h.scenario)
	mux.HandleFunc("POST /scenarios/{id}/attempts", h.newAttempt)
	mux.HandleFunc("POST /exchanges/{id}/answers", h.answerForm)
	mux.HandleFunc("POST /exchanges/{id}/restart", h.restartForm)
	mux.HandleFunc("GET /report", h.report)
	h.configurationRoutes(mux)

	mux.HandleFunc("GET /api/reports", h.apiReports)
	mux.HandleFunc("POST /api/reports", h.apiNewReport)
	mux.HandleFunc("POST /api/reports/{id}/continue", h.apiContinue)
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
	b, err := h.config.SPMetadata()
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
	id := r.PathValue("id")
	var req *sp.Request
	err := h.reports.With(id, func(open *run.Run) (err error) {
		req, err = open.Begin(id)
		return err
	})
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
	id, refusal, err := h.receive(r.PostForm.Get("RelayState"), r.PostForm.Get("SAMLResponse"))
	if err != nil && status(err) == http.StatusInternalServerError {
		h.message(w, http.StatusInternalServerError, "Response not recorded", err.Error()+". The exchange is still open: solve the problem and reload this page to send the response again.", "")
		return
	}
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

func (h *server) receive(relayState, response string) (scenario, refusal string, err error) {
	err = h.reports.With(relayState, func(open *run.Run) (err error) {
		scenario, refusal, err = open.Receive(relayState, response)
		return err
	})
	return scenario, refusal, err
}

func status(err error) int {
	_, wait := errors.AsType[*run.WaitError](err)
	switch {
	case wait:
		return http.StatusTooEarly
	case errors.Is(err, run.ErrNotFound):
		return http.StatusNotFound
	case errors.Is(err, run.ErrState), errors.Is(err, run.ErrClosed):
		return http.StatusConflict
	case errors.Is(err, configure.ErrReadOnly):
		return http.StatusForbidden
	case errors.Is(err, run.ErrInput):
		return http.StatusBadRequest
	}
	return http.StatusInternalServerError
}

func (h *server) fail(w http.ResponseWriter, err error) {
	if errors.Is(err, run.ErrClosed) {
		h.message(w, status(err), "The report is not open", err.Error()+". Continue it in the home page, in another window, and then reload this one.", "")
		return
	}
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

func (h *server) index(w http.ResponseWriter, r *http.Request) {
	saved, err := h.reports.List()
	if err != nil {
		h.fail(w, err)
		return
	}
	current, open := h.reports.Current()
	if !open && len(saved) == 0 && !h.config.View().Ready {
		http.Redirect(w, r, "/configuration", http.StatusSeeOther)
		return
	}
	render(w, http.StatusOK, "index.html", map[string]any{"Saved": saved, "Open": open, "ID": current.ID(), "Report": current.Report()})
}

func (h *server) newReport(w http.ResponseWriter, r *http.Request) {
	_, err := h.reports.New()
	if errors.Is(err, run.ErrNoIdP) {
		http.Redirect(w, r, "/configuration", http.StatusSeeOther)
		return
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (h *server) continueReport(w http.ResponseWriter, r *http.Request) {
	if _, err := h.reports.Continue(r.PathValue("id")); err != nil {
		h.fail(w, err)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (h *server) report(w http.ResponseWriter, _ *http.Request) {
	current, _ := h.reports.Current()
	w.Header().Set("Content-Security-Policy", reportCSP)
	render(w, http.StatusOK, "report.html", newReportView(current.Report()))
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

func (h *server) view(r *run.Run, sc *suite.Scenario, i int, id string) (exchangeView, error) {
	x, from, err := r.Exchange(id)
	if err != nil {
		return exchangeView{}, err
	}
	step := sc.Steps[i]
	v := exchangeView{ID: id, StartURL: h.startURL(id), State: state(x), Request: x.Request, ForceAuthn: x.ForceAuthn, Complete: step.Do, X: x,
		Wait: step.MinWait(r.Settings()).Seconds()}
	if step.Pause {
		v.Pause = r.Settings().Wait().Seconds()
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

func describe(settings suite.Settings, s *suite.Scenario) (*suite.Scenario, scenarioView) {
	sc, missing := s.For(settings.Declarations)
	plain := strings.NewReplacer("*W*", settings.Wait().String(), "`", "").Replace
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
	current, _ := h.reports.Current()
	sc, v := describe(current.Settings(), found)
	rep := current.Report()
	i := slices.IndexFunc(rep.Scenarios, func(s suite.ScenarioReport) bool { return s.ID == sc.ID })
	var xs []exchangeView
	for n, x := range rep.Scenarios[i].Exchanges {
		e, err := h.view(current, sc, n, x.ID)
		if err != nil {
			h.fail(w, err)
			return
		}
		xs = append(xs, e)
	}
	render(w, http.StatusOK, "scenario.html", map[string]any{"S": v, "Exchanges": xs, "Result": rep.Scenarios[i]})
}

func (h *server) newAttempt(w http.ResponseWriter, r *http.Request) {
	_, a, err := h.reports.Start(r.PathValue("id"))
	if err != nil {
		h.fail(w, err)
		return
	}
	http.Redirect(w, r, "/scenarios/"+a.Scenario, http.StatusSeeOther)
}

func (h *server) answer(id string, a suite.Answers) error {
	return h.reports.With(id, func(open *run.Run) error { return open.Answer(id, a) })
}

func (h *server) restart(id string) error {
	return h.reports.With(id, func(open *run.Run) error { return open.Restart(id) })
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
	if err := h.answer(r.PathValue("id"), a); err != nil {
		h.fail(w, err)
		return
	}
	back(w, r)
}

func (h *server) restartForm(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	if err := h.restart(r.PathValue("id")); err != nil {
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
	current, _ := h.reports.Current()
	out := []scenarioView{}
	for _, s := range suite.Scenarios {
		_, v := describe(current.Settings(), s)
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *server) apiNewAttempt(w http.ResponseWriter, r *http.Request) {
	current, a, err := h.reports.Start(r.PathValue("id"))
	if err != nil {
		apiFail(w, err)
		return
	}
	sc, _ := describe(current.Settings(), suite.Find(a.Scenario))
	xs := []exchangeView{}
	for i, x := range a.Exchanges {
		v, err := h.view(current, sc, i, x.ID)
		if err != nil {
			apiFail(w, err)
			return
		}
		xs = append(xs, v)
	}
	writeJSON(w, http.StatusCreated, map[string]any{"scenario": a.Scenario, "exchanges": xs})
}

func (h *server) apiExchange(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	open, err := h.reports.Of(id)
	if err != nil {
		apiFail(w, err)
		return
	}
	x, from, err := open.Exchange(id)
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
	if err := h.answer(r.PathValue("id"), a); err != nil {
		apiFail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *server) apiRestart(w http.ResponseWriter, r *http.Request) {
	if err := h.restart(r.PathValue("id")); err != nil {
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
	current, _ := h.reports.Current()
	_, v := describe(current.Settings(), s)
	rep := current.Report()
	i := slices.IndexFunc(rep.Scenarios, func(x suite.ScenarioReport) bool { return x.ID == s.ID })
	writeJSON(w, http.StatusOK, map[string]any{"scenario": v, "result": rep.Scenarios[i]})
}

func (h *server) apiSave(w http.ResponseWriter, _ *http.Request) {
	h.saving.Lock()
	defer h.saving.Unlock()
	current, open := h.reports.Current()
	if !open {
		apiFail(w, fmt.Errorf("no report is open: %w", run.ErrState))
		return
	}
	rep := current.Report()
	paths, err := h.save(rep)
	if err != nil {
		apiFail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"files": paths, "has_not_met": rep.HasNotMet, "summary": rep.Summary})
}

func (h *server) apiReset(w http.ResponseWriter, _ *http.Request) {
	current, _ := h.reports.Current()
	if err := current.Reset(); err != nil {
		apiFail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *server) apiReport(w http.ResponseWriter, _ *http.Request) {
	current, _ := h.reports.Current()
	writeJSON(w, http.StatusOK, current.Report())
}

func (h *server) apiReports(w http.ResponseWriter, _ *http.Request) {
	list, err := h.reports.List()
	if err != nil {
		apiFail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (h *server) apiNewReport(w http.ResponseWriter, _ *http.Request) {
	r, err := h.reports.New()
	h.apiOpened(w, http.StatusCreated, r, err)
}

func (h *server) apiContinue(w http.ResponseWriter, r *http.Request) {
	opened, err := h.reports.Continue(r.PathValue("id"))
	h.apiOpened(w, http.StatusOK, opened, err)
}

func (h *server) apiOpened(w http.ResponseWriter, code int, r *run.Run, err error) {
	if err != nil {
		apiFail(w, err)
		return
	}
	s, err := h.reports.Describe(r.ID())
	if err != nil {
		apiFail(w, err)
		return
	}
	writeJSON(w, code, s)
}
