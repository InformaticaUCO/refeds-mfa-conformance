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

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/sp"
	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/suite"
)

// version of the format of the files. A suite never touches those of another version.
const version = 1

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
	Attempts     []*suite.Attempt   `json:"attempts"`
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
	if v.Version != version {
		return nil, fmt.Errorf("the file has version %d of the format, and this suite reads version %d", v.Version, version)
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
	return f, nil
}

// writeFile replaces the file at once, so that there is always a whole one. Only the owner can read it: it holds personal data.
func writeFile(path string, f *savedFile) (err error) {
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	t, err := os.CreateTemp(dir, ".*.tmp") // with mode 0600
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = os.Remove(t.Name())
		}
	}()
	_, err = t.Write(b)
	if err == nil {
		err = t.Sync()
	}
	if err := errors.Join(err, t.Close()); err != nil {
		return err
	}
	if err := os.Rename(t.Name(), path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil { //nolint:gosec // directory of the operator
		_ = d.Sync() // not every system can, and the change is already in place
		_ = d.Close()
	}
	return nil
}
