package server

import (
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"regexp"
	"slices"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/run"
	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/suite"
)

// checks are the manual ones that apply, as the report shows them.
type checks struct {
	Groups       []checkGroup
	Asked        int
	Answered     int
	Counts       []declaredCount
	No           []checkView // to an obligation
	Follows      []checkView // definitions that are not met either
	Departs      []checkView
	Contradicted []checkView
}

type checkGroup struct {
	guidanceGroup
	Checks []checkView
}

type checkView struct {
	suite.EntryReport
	guidance
	Inputs []inputView
	Report string // that the form is for; empty if it cannot be answered here
}

// ID settles which one it is.
func (c checkView) ID() string { return c.EntryReport.ID }

// Derived says that nobody is asked.
func (c checkView) Derived() bool { return c.Question == "" }

// Elsewhere says that the failure may be in a way in that this definition is not about.
func (c checkView) Elsewhere() bool {
	return c.ID() == "R-3.5-c" && c.Kind() == suite.Unanswered &&
		slices.ContainsFunc(c.Inputs, func(in inputView) bool { return in.Entry == "R-3.4-a" && in.Reply == suite.ReplyNo })
}

type inputView struct {
	suite.Input
	Label string
	Doubt bool // the scenarios contradict it
}

type declaredCount struct {
	Kind suite.DeclaredKind
	N    int
}

// kindTexts has every kind, first what needs attention.
var kindTexts = []struct {
	Kind suite.DeclaredKind
	Name string
}{
	{suite.DeclaredNo, "declared no"},
	{suite.DeclaredDeparts, "declared no, a recommendation"},
	{suite.DeclaredUnknown, "declared not known"},
	{suite.Unanswered, "not answered"},
	{suite.DeclaredYes, "declared yes"},
	{suite.DeclaredInfo, "declared, for information"},
}

func kindName(k suite.DeclaredKind) string {
	for _, t := range kindTexts {
		if t.Kind == k {
			return t.Name
		}
	}
	return ""
}

// Badge names what is declared, or what follows. It never uses the name of a result.
func (c checkView) Badge() string {
	switch k := c.Kind(); {
	case c.Derived() && k == suite.Unanswered:
		return "follows: open"
	case c.Derived():
		return "follows: " + string(c.Declared.Reply)
	case k == suite.DeclaredInfo:
		return "declared " + string(c.Declared.Reply) + ", for information"
	default:
		return kindName(k)
	}
}

func newChecks(r *suite.Report) checks {
	entries := map[string]suite.EntryReport{}
	for _, e := range r.Entries {
		if e.Outcome == suite.Manual {
			entries[e.ID] = e
		}
	}
	var out checks
	for _, g := range checkGroups {
		group := checkGroup{guidanceGroup: g}
		for _, text := range g.Checks {
			e, applies := entries[text.ID]
			if !applies {
				continue
			}
			c := checkView{EntryReport: e, guidance: text}
			if e.Declared != nil {
				for _, in := range e.Declared.From {
					from := entries[in.Entry]
					c.Inputs = append(c.Inputs, inputView{in, inputLabel(in), from.Declared != nil && len(from.Declared.ContradictedBy) > 0})
				}
			}
			group.Checks = append(group.Checks, c)
			out.add(c)
		}
		if len(group.Checks) > 0 {
			out.Groups = append(out.Groups, group)
		}
	}
	for _, t := range kindTexts {
		if n := r.Declared[t.Kind]; n > 0 {
			out.Counts = append(out.Counts, declaredCount{t.Kind, n})
		}
	}
	return out
}

func (cs *checks) add(c checkView) {
	kind := c.Kind()
	if c.Derived() {
		if kind == suite.DeclaredNo {
			cs.Follows = append(cs.Follows, c)
		}
		return
	}
	cs.Asked++
	if kind != suite.Unanswered {
		cs.Answered++
	}
	if kind == suite.DeclaredNo {
		cs.No = append(cs.No, c)
	}
	if kind == suite.DeclaredDeparts {
		cs.Departs = append(cs.Departs, c)
	}
	if c.Declared != nil && len(c.Declared.ContradictedBy) > 0 {
		cs.Contradicted = append(cs.Contradicted, c)
	}
}

// answerable makes the forms, for that report.
func (cs *checks) answerable(report string) {
	for _, g := range cs.Groups {
		for i := range g.Checks {
			g.Checks[i].Report = report
		}
	}
}

func inputLabel(in suite.Input) string {
	if in.Observed {
		return map[suite.Reply]string{suite.ReplyYes: "met", suite.ReplyNo: "not met", "": "not judged"}[in.Reply] + " in the scenarios"
	}
	return map[suite.Reply]string{suite.ReplyYes: "yes", suite.ReplyNo: "no", suite.ReplyUnknown: "not known", "": "open"}[in.Reply]
}

var identifier = regexp.MustCompile(`\b(?:S-\d\d|R-[\d.]+-[a-z])\b`)

// linked escapes s and makes a link of each scenario or requirement in it.
func linked(s string) template.HTML {
	return template.HTML(identifier.ReplaceAllString(template.HTMLEscapeString(s), `<a href="#$0">$0</a>`)) //nolint:gosec // escaped here
}

func (h *server) checkRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /checks/{id}", h.checkForm)
	mux.HandleFunc("POST /api/checks/{id}", h.apiCheck)
	mux.HandleFunc("DELETE /api/checks/{id}", h.apiClearCheck)
}

func (h *server) checkForm(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	if err := r.ParseForm(); err != nil {
		h.message(w, http.StatusBadRequest, "Not possible", err.Error(), "")
		return
	}
	id, report := r.PathValue("id"), r.PostForm.Get("report")
	if report == "" {
		h.fail(w, fmt.Errorf("the answer does not say its report: %w", run.ErrState))
		return
	}
	a := &suite.CheckAnswer{Reply: suite.Reply(r.PostForm.Get("answer")), Note: r.PostForm.Get("note")}
	if r.PostForm.Get("clear") != "" {
		a = nil
	}
	err := h.reports.Declare(report, id, a)
	if status(err) == http.StatusBadRequest {
		render(w, http.StatusBadRequest, "message.html", map[string]string{"Title": "Answer not saved", "Text": err.Error() + ".", "Check": id})
		return
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	http.Redirect(w, r, "/report#"+id, http.StatusSeeOther)
}

func (h *server) apiCheck(w http.ResponseWriter, r *http.Request) {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	d.DisallowUnknownFields()
	var in struct {
		Answer suite.Reply `json:"answer"`
		Note   string      `json:"note"`
	}
	if err := d.Decode(&in); err != nil {
		apiFail(w, fmt.Errorf("%w: %w", run.ErrInput, err))
		return
	}
	h.apiDeclare(w, r, &suite.CheckAnswer{Reply: in.Answer, Note: in.Note})
}

func (h *server) apiClearCheck(w http.ResponseWriter, r *http.Request) { h.apiDeclare(w, r, nil) }

func (h *server) apiDeclare(w http.ResponseWriter, r *http.Request, a *suite.CheckAnswer) {
	if err := h.reports.Declare("", r.PathValue("id"), a); err != nil {
		apiFail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// repliesOffered are the answers of the form.
func repliesOffered() []reply {
	return []reply{{suite.ReplyYes, "Yes"}, {suite.ReplyNo, "No"}, {suite.ReplyUnknown, "Do not know"}}
}

type reply struct {
	Value suite.Reply
	Name  string
}

// Said tells whether that is the current answer.
func (c checkView) Said(r suite.Reply) bool { return c.Declared != nil && c.Declared.Reply == r }
