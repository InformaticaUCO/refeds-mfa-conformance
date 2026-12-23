// Package configure changes the configuration while the suite runs: in the file, for the new reports and in the open one.
package configure

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/crewjam/saml"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/config"
	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/run"
	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/suite"
)

// ErrReadOnly means that only the file can change the configuration.
var ErrReadOnly = errors.New("the suite runs with -allow-remote, so anybody could change the configuration: change it in the file and start the suite again")

// Fields of an InvalidError, as in the file.
const (
	Metadata  = "idp_metadata"
	EntityID  = "idp_entity_id"
	Tolerance = "clock_tolerance"
)

// InvalidError says what is wrong in each field.
type InvalidError struct {
	Fields map[string]string
	IdPs   []string // to choose from, if the metadata has several
}

func (e *InvalidError) Error() string {
	var out []string
	for _, f := range slices.Sorted(maps.Keys(e.Fields)) {
		out = append(out, f+": "+e.Fields[f])
	}
	return strings.Join(out, "; ")
}

// Edit is a change. What is nil stays as it is. It has no paths, because a page could then write or read any file.
type Edit struct {
	Report       *string             `json:"-"`                // the open one that it is for, or run.ErrChanged. Nil for whichever is open
	Metadata     *string             `json:"idp_metadata"`     // an address, which is fetched now
	XML          *string             `json:"idp_metadata_xml"` // instead of an address
	EntityID     *string             `json:"idp_entity_id"`    // needed if the metadata has several IdPs
	Declarations *suite.Declarations `json:"declarations"`
	Tolerance    *string             `json:"clock_tolerance"`
	SignRequests *bool               `json:"sign_requests"`
}

// Fixed is what only the file can change.
type Fixed struct {
	Listen    string `json:"listen"`
	BaseURL   string `json:"base_url"`
	EntityID  string `json:"entity_id"`
	KeyFile   string `json:"key_file"`
	CertFile  string `json:"certificate_file"`
	ReportDir string `json:"report_dir"`
}

// View is the configuration in use: that of the open report or, if there is none, that of new ones.
type View struct {
	Ready        bool               `json:"ready"` // there is an IdP, so reports can be made
	ReadOnly     bool               `json:"read_only"`
	Report       string             `json:"report,omitempty"`   // the open one
	Last         string             `json:"last_idp,omitempty"` // of new reports, if it is another one
	IdP          string             `json:"idp"`
	Metadata     string             `json:"idp_metadata,omitempty"`      // address
	File         string             `json:"idp_metadata_file,omitempty"` // if there is no address
	Declarations suite.Declarations `json:"declarations"`
	Tolerance    string             `json:"clock_tolerance"`
	SignRequests bool               `json:"sign_requests"`
	Signed       bool               `json:"requests_signed"` // also if the IdP asks for it
	Fixed        Fixed              `json:"fixed"`
}

// Configuration is safe for concurrent use.
type Configuration struct {
	file     *config.Config // as it was at the start
	reports  *run.Reports
	readOnly bool

	changing sync.Mutex             // one change at a time
	metadata atomic.Pointer[string] // file in use for new reports, empty if it is an address
}

// New needs the reports to be already set up with the file.
func New(file *config.Config, reports *run.Reports, readOnly bool) *Configuration {
	c := &Configuration{file: file, reports: reports, readOnly: readOnly}
	name := ""
	if file.MetadataURL() == "" {
		name = file.IdPMetadata
	}
	c.metadata.Store(&name)
	return c
}

// ReadOnly says that Apply always fails.
func (c *Configuration) ReadOnly() bool { return c.readOnly }

// SPMetadata is the metadata of the SP, to register it at the IdP.
func (c *Configuration) SPMetadata() ([]byte, error) {
	s, _ := c.reports.Setup()
	return s.SP.Metadata()
}

// View of what is in use now.
func (c *Configuration) View() View {
	s, open := c.reports.Setup()
	last := c.reports.Last()
	v := View{
		Ready: s.SP.IdP() != "", ReadOnly: c.readOnly, Report: open, IdP: s.SP.IdP(), Metadata: redact(s.Source),
		Declarations: s.Settings.Declarations, Tolerance: config.FormatTolerance(s.Settings.Tolerance),
		SignRequests: s.SP.SignRequests(), Signed: s.SP.Signs(),
		Fixed: Fixed{
			Listen: c.file.Listen, BaseURL: c.file.Base.String(), EntityID: c.file.EntityID,
			KeyFile: c.file.KeyFile, CertFile: c.file.CertFile, ReportDir: c.file.ReportDir,
		},
	}
	if last.SP.IdP() != v.IdP {
		v.Last = last.SP.IdP()
	}
	if v.Ready && v.Metadata == "" && sameIdP(s, last) {
		v.File = filepath.Base(*c.metadata.Load())
	}
	return v
}

func sameIdP(a, b run.Setup) bool {
	return a.Source == b.Source && bytes.Equal(a.SP.IdPMetadata(), b.SP.IdPMetadata())
}

func redact(address string) string {
	u, err := url.Parse(address)
	if err != nil {
		return ""
	}
	return u.Redacted()
}

// source is where the metadata of a change comes from.
type source struct {
	idp     *saml.EntityDescriptor
	address string
	raw     []byte
}

// Apply checks the whole change, saves it and starts to use it. If anything fails, nothing changes. A report never changes its IdP:
// if there was one open of another IdP, it closes, and Apply returns its ID.
func (c *Configuration) Apply(ctx context.Context, e Edit) (closed string, err error) {
	if c.readOnly {
		return "", ErrReadOnly
	}
	c.changing.Lock()
	defer c.changing.Unlock()
	now, open := c.reports.Setup()
	if e.Report != nil && *e.Report != open {
		return "", run.ErrChanged
	}
	bad := &InvalidError{Fields: map[string]string{}}

	next := now
	if e.Declarations != nil {
		next.Settings.Declarations = *e.Declarations
	}
	if e.Tolerance != nil {
		if next.Settings.Tolerance, err = config.ParseTolerance(strings.TrimSpace(*e.Tolerance)); err != nil {
			bad.Fields[Tolerance] = err.Error()
		}
	}
	sign := now.SP.SignRequests()
	if e.SignRequests != nil {
		sign = *e.SignRequests
	}

	md, field, err := c.source(ctx, now, e)
	if err != nil {
		bad.Fields[field] = err.Error()
		if s, ok := errors.AsType[*config.SeveralError](err); ok {
			bad.IdPs = s.IdPs
		}
	} else if next.SP, err = now.SP.With(md.idp, sign); err != nil {
		bad.Fields[Metadata] = err.Error()
	}
	if len(bad.Fields) > 0 {
		return "", bad
	}
	next.Source = md.address

	keep := sameIdP(next, c.reports.Last()) && md.raw == nil
	raw := md.raw
	if raw == nil {
		raw = next.SP.IdPMetadata() // from the report
	}
	undo, err := c.file.Save(config.Edited{
		KeepMetadata: keep, Source: md.address, Upload: raw, IdPEntityID: next.SP.IdP(),
		Declarations: next.Settings.Declarations, Tolerance: next.Settings.Tolerance, SignRequests: sign,
	})
	if err != nil {
		return "", fmt.Errorf("the configuration could not be saved: %w", err)
	}
	if closed, err = c.reports.Configure(next, open); err != nil {
		return "", errors.Join(err, undo())
	}
	if !keep {
		name := ""
		if md.address == "" {
			name = filepath.Join(c.file.Dir(), config.UploadedMetadata)
		}
		c.metadata.Store(&name)
	}
	return closed, nil
}

// source finds the IdP of a change. If it fails, field is where the problem is.
func (c *Configuration) source(ctx context.Context, now run.Setup, e Edit) (s source, field string, err error) {
	id := ""
	if e.EntityID != nil {
		id = strings.TrimSpace(*e.EntityID)
	}
	switch {
	case e.Metadata != nil && e.XML != nil:
		return s, Metadata, errors.New("give an address or a file, not both")
	case e.XML != nil:
		s.raw = []byte(*e.XML)
		if len(s.raw) > config.MaxMetadata {
			return s, Metadata, fmt.Errorf("larger than %d MiB", config.MaxMetadata>>20)
		}
	case e.Metadata != nil:
		s.address = strings.TrimSpace(*e.Metadata)
		if now.Source != "" && s.address == redact(now.Source) { // as shown, without its password
			s.address = now.Source
		}
		s.raw, err = config.Fetch(ctx, s.address)
	case now.SP.IdP() == "":
		return s, Metadata, errors.New("missing: give an address or a file")
	case id == "" || id == now.SP.IdP():
		return source{idp: now.SP.IdPDescriptor(), address: now.Source}, "", nil
	case now.Source != "":
		s.address = now.Source
		s.raw, err = config.Fetch(ctx, s.address)
	case sameIdP(now, c.reports.Last()):
		s.raw, err = config.ReadMetadata(*c.metadata.Load())
	default:
		return s, EntityID, errors.New("the report only has the metadata of its own IdP: give the address or the file again")
	}
	if err != nil {
		return s, Metadata, err
	}
	if s.idp, err = config.ParseMetadata(s.raw, id); err != nil {
		_, several := errors.AsType[*config.SeveralError](err)
		if several || id != "" && errors.Is(err, config.ErrNoEntity) {
			return s, EntityID, err
		}
		return s, Metadata, err
	}
	return s, "", nil
}
