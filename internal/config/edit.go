package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/atomicfile"
	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/suite"
)

// UploadedMetadata is the file, beside the configuration, of the metadata uploaded from the web.
const UploadedMetadata = "idp-metadata-uploaded.xml"

// Edited has the fields that the web can change, already checked.
type Edited struct {
	KeepMetadata bool   // leave idp_metadata and idp_entity_id as they are
	Source       string // address of the metadata; if empty, Upload has them
	Upload       []byte
	IdPEntityID  string
	Declarations suite.Declarations
	Tolerance    time.Duration
	SignRequests bool
}

// Save writes them to the file, or makes it, and keeps its other fields as they are written. If it fails, nothing changes.
func (c *Config) Save(e Edited) (undo func() error, err error) {
	path := c.path
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real
	}
	f := &Config{}
	if err := decode(path, f); errors.Is(err, fs.ErrNotExist) {
		f.Listen, f.BaseURL = c.Listen, c.BaseURL
	} else if err != nil {
		return nil, err
	}
	f.Declarations, f.Tolerance, f.SignRequests = e.Declarations, FormatTolerance(e.Tolerance), e.SignRequests
	var undos []func() error
	undo = func() (err error) {
		for _, u := range undos {
			err = errors.Join(err, u())
		}
		return err
	}
	if !e.KeepMetadata {
		f.IdPMetadata, f.IdPEntityID = e.Source, e.IdPEntityID
		if e.Source == "" {
			f.IdPMetadata = UploadedMetadata
			u, err := replace(filepath.Join(filepath.Dir(c.path), UploadedMetadata), e.Upload)
			if err != nil {
				return nil, err
			}
			undos = append(undos, u)
		}
	}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return nil, errors.Join(err, undo())
	}
	u, err := replace(path, append(b, '\n'))
	if err != nil {
		return nil, errors.Join(err, undo())
	}
	undos = append(undos, u)
	return undo, nil
}

func replace(path string, b []byte) (undo func() error, err error) {
	old, err := os.ReadFile(path) //nolint:gosec // the configuration of the operator, or beside it
	missing := errors.Is(err, fs.ErrNotExist)
	if err != nil && !missing {
		return nil, err
	}
	if err := atomicfile.Write(path, b); err != nil {
		return nil, err
	}
	return func() error {
		var err error
		if missing {
			err = os.Remove(path)
		} else {
			err = atomicfile.Write(path, old)
		}
		if err != nil {
			return fmt.Errorf("%s could not be restored: %w", path, err)
		}
		return nil
	}, nil
}
