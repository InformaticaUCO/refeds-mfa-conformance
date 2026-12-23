package run

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"time"

	"github.com/crewjam/saml/samlsp"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/atomicfile"
	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/sp"
	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/suite"
)

// version of the format of the files. Earlier ones can be read too. A suite never touches those of a later one, and before version 3
// it would drop the manual checks.
const version = 3

const extension = ".json"

// validID keeps the files inside the directory: no separators, and no leading dot.
var validID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)

type savedFile struct {
	Version      int                `json:"version"`
	Created      time.Time          `json:"created"`
	Updated      time.Time          `json:"updated"`
	IdP          string             `json:"idp"`
	SP           string             `json:"sp"`
	ACS          string             `json:"acs"`
	Declarations suite.Declarations `json:"declarations"`
	Tolerance    string             `json:"clock_tolerance"`
	SignRequests bool               `json:"sign_requests"`
	Source       string             `json:"idp_metadata,omitempty"` // address of the metadata, if it came from one
	Metadata     string             `json:"idp_metadata_xml"`
	Attempts     []*suite.Attempt   `json:"attempts"`

	Checks map[string]suite.CheckAnswer `json:"manual_checks,omitempty"`
}

func readFile(path string) (*savedFile, error) {
	b, err := os.ReadFile(path) //nolint:gosec // the caller checks the ID
	if err != nil {
		return nil, err
	}
	var v struct {
		Version int `json:"version"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, fmt.Errorf("the file is damaged: %w", err)
	}
	if v.Version < 1 || v.Version > version {
		return nil, fmt.Errorf("the file has version %d of the format, and this suite reads up to version %d", v.Version, version)
	}
	f := &savedFile{}
	if err := json.Unmarshal(b, f); err != nil {
		return nil, fmt.Errorf("the file is damaged: %w", err)
	}
	for _, a := range f.Attempts {
		if a == nil || slices.Contains(a.Exchanges, nil) {
			return nil, errors.New("the file is damaged: an attempt or exchange is empty")
		}
		for _, x := range a.Exchanges {
			if x.Response == nil {
				continue
			}
			for i := range x.Response.Statements {
				s := &x.Response.Statements[i]
				s.Instant = sp.Instant(s.AuthnInstant) // not in the JSON, and the rules on times need it
			}
		}
	}
	for id, a := range f.Checks {
		if err := a.Check(); err != nil || suite.Question(id) == "" {
			return nil, fmt.Errorf("the file is damaged: manual check %q is not valid", id)
		}
	}
	return f, nil
}

// writeFile replaces the file. Only the owner can read it: it holds personal data.
func writeFile(path string, f *savedFile) error {
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return atomicfile.Write(path, b)
}

// setup of the report, on the SP of the current one. A file of version 1 has no metadata, so it needs that the current IdP is its own.
func (f *savedFile) setup(current Setup) (Setup, error) {
	tolerance, err := time.ParseDuration(f.Tolerance)
	if err != nil || tolerance < 0 {
		return Setup{}, errors.New("the file is damaged: the clock tolerance is not valid")
	}
	settings := suite.Settings{Declarations: f.Declarations, Tolerance: tolerance}
	if f.Version == 1 {
		if f.IdP != current.SP.IdP() {
			return Setup{}, fmt.Errorf("it was saved by an earlier version, without the metadata of its IdP: configure %s to continue it", f.IdP)
		}
		return Setup{Settings: settings, SP: current.SP, Source: current.Source}, nil
	}
	idp, err := samlsp.ParseMetadata([]byte(f.Metadata))
	if err != nil {
		return Setup{}, fmt.Errorf("the file is damaged: metadata of the IdP: %w", err)
	}
	if idp.EntityID != f.IdP {
		return Setup{}, fmt.Errorf("the file is damaged: it is of the IdP %s, but has the metadata of %s", f.IdP, idp.EntityID)
	}
	s, err := current.SP.With(idp, f.SignRequests)
	if err != nil {
		return Setup{}, fmt.Errorf("the file is damaged: %w", err)
	}
	return Setup{Settings: settings, SP: s, Source: f.Source}, nil
}
