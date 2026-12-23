package server

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/config"
	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/configure"
	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/run"
	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/suite"
)

// maxConfiguration of a request. Beyond it there is no telling what the form had.
const maxConfiguration = 4 * config.MaxMetadata

func (h *server) configurationRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /configuration", h.configuration)
	mux.HandleFunc("POST /configuration", h.configurationForm)
	mux.HandleFunc("GET /api/configuration", h.apiConfiguration)
	mux.HandleFunc("POST /api/configuration", h.apiConfigure)
}

// keptUpload has the last file that could not be saved, because a browser does not send it again. Only one, to bound the memory.
type keptUpload struct {
	mu                sync.Mutex
	token, name, data string
}

func (u *keptUpload) keep(name, data string) (token string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.token, u.name, u.data = rand.Text(), name, data
	return u.token
}

func (u *keptUpload) get(token string) (name, data string, ok bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if token == "" || token != u.token {
		return "", "", false
	}
	return u.name, u.data, true
}

func (u *keptUpload) forget() {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.token, u.name, u.data = "", "", ""
}

// configurationFields are those of the form, as they were typed.
type configurationFields struct {
	Report       string // the open one when the page was made
	Address      string
	Refresh      bool
	EntityID     string
	Upload       string // token
	UploadName   string
	Tolerance    string
	SignRequests bool
	Declarations suite.Declarations

	file     string
	fileSent bool
}

type configurationPage struct {
	configure.View
	Form    configurationFields
	ACS     string
	Saved   string
	Problem string // of the whole form
	Errors  map[string]string
	IdPs    []string
	Groups  []declarationGroup
}

type declaration struct {
	ID, Text, Hint string
	On             bool
}

type declarationGroup struct {
	Title        string
	Declarations []declaration
}

func declarationGroups(d suite.Declarations) []declarationGroup {
	return []declarationGroup{
		{"What the IdP offers", []declaration{
			{"D-1", "General MFA", "It can ask for a second factor of any kind, such as a code or a push notification.", d.General},
			{"D-2", "Phishing-Resistant MFA", "It can ask for a phishing-resistant authenticator, such as a security key or a passkey.", d.PHR},
			{"D-3", "It skips the second factor on a remembered device", "Only if that happens when General MFA is requested. Leave it off if the IdP remembers devices but asks anyway.", d.RememberDevice},
		}},
		{"What your test users can do", []declaration{
			{"D-4", "User G can sign in with General MFA", "Without a phishing-resistant factor. The second factor can be enrolled during the test.", d.UserG},
			{"D-5", "User P can sign in with Phishing-Resistant MFA", "It has a phishing-resistant authenticator already enrolled.", d.UserP},
			{"D-6", "User P can also sign in with General MFA", "That is, with another second factor instead of the phishing-resistant one.", d.UserPGeneral},
		}},
	}
}

func (h *server) renderConfiguration(w http.ResponseWriter, code int, p configurationPage) {
	p.ACS = h.base.JoinPath("saml", "acs").String()
	p.Groups = declarationGroups(p.Form.Declarations)
	render(w, code, "configuration.html", p)
}

func fieldsOf(v configure.View) configurationFields {
	return configurationFields{Report: v.Report, Address: v.Metadata, Tolerance: v.Tolerance, SignRequests: v.SignRequests, Declarations: v.Declarations}
}

func (h *server) configuration(w http.ResponseWriter, r *http.Request) {
	v := h.config.View()
	h.renderConfiguration(w, http.StatusOK, configurationPage{View: v, Form: fieldsOf(v), Saved: r.URL.Query().Get("saved")})
}

func readConfiguration(w http.ResponseWriter, r *http.Request) (f configurationFields, err error) {
	r.Body = http.MaxBytesReader(w, r.Body, maxConfiguration)
	if err := r.ParseMultipartForm(config.MaxMetadata + maxBody); err != nil { //nolint:gosec // limited above
		return f, err
	}
	defer func() { _ = r.MultipartForm.RemoveAll() }()
	on := func(name string) bool { return r.PostForm.Get(name) != "" }
	f = configurationFields{
		Report: r.PostForm.Get("report"), Address: strings.TrimSpace(r.PostForm.Get(configure.Metadata)), Refresh: on("refresh"),
		EntityID: r.PostForm.Get(configure.EntityID), Upload: r.PostForm.Get("upload"), Tolerance: r.PostForm.Get(configure.Tolerance), SignRequests: on("sign_requests"),
		Declarations: suite.Declarations{General: on("D-1"), PHR: on("D-2"), RememberDevice: on("D-3"), UserG: on("D-4"), UserP: on("D-5"), UserPGeneral: on("D-6")},
	}
	file, header, err := r.FormFile("metadata_file")
	if errors.Is(err, http.ErrMissingFile) || err == nil && header.Filename == "" {
		return f, nil
	}
	if err != nil {
		return f, err
	}
	defer func() { _ = file.Close() }()
	b, err := io.ReadAll(io.LimitReader(file, config.MaxMetadata+1))
	f.file, f.fileSent, f.UploadName = string(b), true, filepath.Base(header.Filename)
	return f, err
}

// edit compares the form with what is in use, so that the metadata is only fetched if its address is new or the user asks for it.
func (f configurationFields) edit(v configure.View) configure.Edit {
	e := configure.Edit{Report: &f.Report, EntityID: &f.EntityID, Declarations: &f.Declarations, Tolerance: &f.Tolerance, SignRequests: &f.SignRequests}
	if f.fileSent {
		e.XML = &f.file
	}
	if f.Address != v.Metadata || f.Refresh && f.Address != "" && !f.fileSent {
		if f.Address != "" || !f.fileSent {
			e.Metadata = &f.Address
		}
	}
	return e
}

func (h *server) configurationForm(w http.ResponseWriter, r *http.Request) {
	v := h.config.View()
	page := configurationPage{View: v, Form: fieldsOf(v)}
	if h.config.ReadOnly() {
		h.renderConfiguration(w, http.StatusForbidden, page)
		return
	}
	f, err := readConfiguration(w, r)
	if err != nil {
		code := http.StatusBadRequest
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			code = http.StatusRequestEntityTooLarge
		}
		page.Problem = "The form could not be read: " + err.Error()
		h.renderConfiguration(w, code, page)
		return
	}
	page.Form = f
	if f.Report != v.Report {
		h.configurationConflict(w, f, v)
		return
	}
	if !f.fileSent && f.Upload != "" && f.Address == v.Metadata {
		name, data, ok := h.upload.get(f.Upload)
		if !ok {
			page.Form.Upload = ""
			page.Errors = map[string]string{configure.Metadata: "the file is no longer here: choose it again"}
			h.renderConfiguration(w, http.StatusBadRequest, page)
			return
		}
		f.UploadName, f.file, f.fileSent = name, data, true
	}
	closed, err := h.config.Apply(r.Context(), f.edit(v))
	if err == nil {
		h.upload.forget()
		switch {
		case !v.Ready:
			http.Redirect(w, r, "/", http.StatusSeeOther)
		case closed != "":
			http.Redirect(w, r, "/configuration?saved=closed", http.StatusSeeOther)
		default:
			http.Redirect(w, r, "/configuration?saved=yes", http.StatusSeeOther)
		}
		return
	}
	if errors.Is(err, run.ErrChanged) {
		h.configurationConflict(w, f, h.config.View())
		return
	}
	page.Form.Upload, page.Form.UploadName = "", ""
	bad, invalid := errors.AsType[*configure.InvalidError](err)
	if !invalid {
		page.Form.Upload, page.Form.UploadName = h.kept(f)
		page.Problem = err.Error()
		h.renderConfiguration(w, status(err), page)
		return
	}
	page.Errors, page.IdPs = bad.Fields, bad.IdPs
	if bad.Fields[configure.Metadata] == "" { // otherwise the file is of no use
		page.Form.Upload, page.Form.UploadName = h.kept(f)
	}
	h.renderConfiguration(w, http.StatusBadRequest, page)
}

// configurationConflict shows what was sent again, for the report that is open now.
func (h *server) configurationConflict(w http.ResponseWriter, f configurationFields, v configure.View) {
	f.Report = v.Report
	f.Upload, f.UploadName = h.kept(f)
	h.renderConfiguration(w, http.StatusConflict, configurationPage{View: v, Form: f,
		Problem: "Another report was opened or closed since this page was loaded, so nothing was saved. Check that these values are for the IdP below and save again."})
}

// kept keeps the file of the form, if it has one, for the next time that it is sent.
func (h *server) kept(f configurationFields) (token, name string) {
	if f.fileSent {
		return h.upload.keep(f.UploadName, f.file), f.UploadName
	}
	if name, _, ok := h.upload.get(f.Upload); ok {
		return f.Upload, name
	}
	return "", ""
}

func (h *server) apiConfiguration(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, h.config.View())
}

func (h *server) apiConfigure(w http.ResponseWriter, r *http.Request) {
	if h.config.ReadOnly() {
		apiFail(w, configure.ErrReadOnly)
		return
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxConfiguration))
	d.DisallowUnknownFields()
	var e configure.Edit
	if err := d.Decode(&e); err != nil {
		apiFail(w, fmt.Errorf("%w: %w", run.ErrInput, err))
		return
	}
	closed, err := h.config.Apply(r.Context(), e)
	if bad, ok := errors.AsType[*configure.InvalidError](err); ok {
		out := map[string]any{"error": bad.Error(), "fields": bad.Fields}
		if bad.IdPs != nil {
			out["idps"] = bad.IdPs
		}
		writeJSON(w, http.StatusBadRequest, out)
		return
	}
	if err != nil {
		apiFail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		configure.View
		Closed string `json:"closed_report,omitempty"`
	}{h.config.View(), closed})
}
