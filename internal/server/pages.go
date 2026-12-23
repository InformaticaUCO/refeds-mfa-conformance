package server

import (
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/run"
	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/suite"
)

type homeView struct {
	Version string
	Open    bool
	Report  *reportView
	Board   *board
	Next    *scenarioState
	Saved   []run.Saved
}

func (h *server) index(w http.ResponseWriter, r *http.Request) {
	version, _ := h.version() // before the content, so that a change in between is not missed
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
	rep := current.Report()
	b := newBoard(current.Settings(), rep)
	w.Header().Set("Content-Security-Policy", liveCSP)
	render(w, http.StatusOK, "index.html", homeView{Version: version, Open: open, Report: newReportView(rep), Board: b, Next: b.NextAfter(""), Saved: saved})
}

type scenarioPage struct {
	Version string
	Open    bool
	S       scenarioView
	Fresh   bool
	State   scenarioState
	Steps   []step
	Next    *scenarioState
}

// Started says that there is an attempt that counts.
func (p scenarioPage) Started() bool { return len(p.State.Exchanges) > 0 }

// Done says that nothing is due in the scenario.
func (p scenarioPage) Done() bool { return p.State.Standing == done }

func (h *server) scenario(w http.ResponseWriter, r *http.Request) {
	found := suite.Find(r.PathValue("id"))
	if found == nil {
		h.fail(w, run.ErrNotFound)
		return
	}
	p := scenarioPage{}
	p.Version, _ = h.version()
	current, open := h.reports.Current()
	sc, v := describe(current.Settings(), found)
	rep := current.Report()
	b := newBoard(current.Settings(), rep)
	p.Open, p.S, p.Fresh = open, v, strings.Contains(v.Preconditions, "fresh")
	p.State = b.Scenarios[slices.IndexFunc(b.Scenarios, func(s scenarioState) bool { return s.ID == sc.ID })]
	p.Steps = stepsOf(current.Settings(), sc, p.State.Exchanges, rep.Generated)
	for i := range p.Steps {
		if x := p.Steps[i].X; x != nil {
			p.Steps[i].StartURL = h.startURL(x.ID)
		}
	}
	if open {
		p.Next = b.NextAfter(sc.ID)
	}
	w.Header().Set("Content-Security-Policy", liveCSP)
	render(w, http.StatusOK, "scenario.html", p)
}

func (h *server) report(w http.ResponseWriter, _ *http.Request) {
	version, _ := h.version()
	current, open := h.reports.Current()
	if !open {
		w.Header().Set("Content-Security-Policy", liveCSP)
		render(w, http.StatusConflict, "closed.html", version)
		return
	}
	v := newReportView(current.Report())
	v.Version, v.Policy = version, inMeta(liveReportCSP)
	v.Checks.answerable(current.ID())
	w.Header().Set("Content-Security-Policy", liveReportCSP)
	render(w, http.StatusOK, "report.html", v)
}

// download sends the open report as the file that the suite writes at the end.
func (h *server) download(w http.ResponseWriter, name, contentType string, write func(io.Writer, *suite.Report) error) {
	current, open := h.reports.Current()
	if !open {
		h.message(w, http.StatusConflict, noReport, chooseReport, "")
		return
	}
	var b strings.Builder
	if err := write(&b, current.Report()); err != nil {
		h.fail(w, err)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	_, _ = io.WriteString(w, b.String())
}

const (
	noReport     = "No report is open"
	chooseReport = "Make a new one or continue a saved one in the home page."
)

func (h *server) downloadHTML(w http.ResponseWriter, _ *http.Request) {
	h.download(w, "report.html", "text/html; charset=utf-8", WriteReport)
}

func (h *server) downloadJSON(w http.ResponseWriter, _ *http.Request) {
	h.download(w, "report.json", "application/json", writeReportJSON)
}

// writeReportJSON writes the report for programs.
func writeReportJSON(w io.Writer, r *suite.Report) error {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}
