// Package config reads the configuration file and prepares what it names: metadata, key and certificate.
package config

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/crewjam/saml"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/suite"
)

// MaxMetadata is the size limit of the metadata of the IdP.
const MaxMetadata = 10 << 20

// Config is the content of the file. Relative paths start at its directory.
type Config struct {
	Listen       string             `json:"listen,omitzero"`
	BaseURL      string             `json:"base_url,omitzero"`
	EntityID     string             `json:"entity_id,omitzero"`
	IdPMetadata  string             `json:"idp_metadata,omitzero"`
	IdPEntityID  string             `json:"idp_entity_id,omitzero"`
	KeyFile      string             `json:"key_file,omitzero"`
	CertFile     string             `json:"certificate_file,omitzero"`
	SignRequests bool               `json:"sign_requests,omitzero"`
	Declarations suite.Declarations `json:"declarations,omitzero"`
	Tolerance    string             `json:"clock_tolerance,omitzero"`
	ReportDir    string             `json:"report_dir,omitzero"`

	Base      *url.URL      `json:"-"`
	Allowance time.Duration `json:"-"`
	RunsDir   string        `json:"-"` // of the saved reports, beside the file

	path string
}

func defaults() *Config {
	return &Config{Listen: "127.0.0.1:8642", KeyFile: "sp-key.pem", CertFile: "sp-cert.pem", Tolerance: "60s", ReportDir: "report"}
}

// Default is the configuration of a file that does not exist yet.
func Default(path string) (*Config, error) {
	c := defaults()
	c.BaseURL = "http://localhost:8642"
	return c, c.prepare(path)
}

func decode(path string, c *Config) error {
	f, err := os.Open(path) //nolint:gosec // the operator names the file
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	d := json.NewDecoder(f)
	d.DisallowUnknownFields()
	if err := d.Decode(c); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// Load reads and checks the file, and makes its paths absolute.
func Load(path string) (*Config, error) {
	c := defaults()
	if err := decode(path, c); err != nil {
		return nil, err
	}
	if err := c.prepare(path); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *Config) prepare(path string) error {
	path, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	c.path = path
	if c.Base, err = url.Parse(strings.TrimSuffix(c.BaseURL, "/")); err != nil || c.Base.Host == "" || c.Base.Path != "" ||
		c.Base.Scheme != "http" && c.Base.Scheme != "https" {
		return fmt.Errorf("base_url: %q is not an http or https URL without a path", c.BaseURL)
	}
	if c.EntityID == "" {
		c.EntityID = c.Base.JoinPath("saml", "metadata").String()
	}
	if c.Allowance, err = ParseTolerance(c.Tolerance); err != nil {
		return fmt.Errorf("clock_tolerance: %w", err)
	}
	dir := filepath.Dir(path)
	c.RunsDir = within(dir, "runs")
	for _, p := range []*string{&c.KeyFile, &c.CertFile, &c.ReportDir} {
		*p = within(dir, *p)
	}
	if c.IdPMetadata != "" && !isURL(c.IdPMetadata) {
		c.IdPMetadata = within(dir, c.IdPMetadata)
	}
	return nil
}

func within(dir, p string) string {
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(dir, p)
}

func isURL(s string) bool { return strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "http://") }

// Exposed says that other machines can reach the address to listen on.
func (c *Config) Exposed() bool {
	host, _, err := net.SplitHostPort(c.Listen)
	ip := net.ParseIP(host)
	return err != nil || host != "localhost" && (ip == nil || !ip.IsLoopback())
}

// ParseTolerance reads a clock tolerance. Some scenarios wait more than twice this time, so a very long one is a mistake.
func ParseTolerance(s string) (time.Duration, error) {
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 || d > 24*time.Hour {
		return 0, fmt.Errorf("%q is not a duration such as \"60s\", of 24h at most", s)
	}
	return d, nil
}

// FormatTolerance writes it as in the examples: 60s and not 1m0s.
func FormatTolerance(d time.Duration) string {
	return strconv.FormatFloat(d.Seconds(), 'f', -1, 64) + "s"
}

// Metadata reads the metadata of the IdP from its file or URL.
func (c *Config) Metadata(ctx context.Context) (*saml.EntityDescriptor, error) {
	b, err := c.RawMetadata(ctx)
	if err != nil {
		return nil, fmt.Errorf("idp_metadata: %w", err)
	}
	e, err := ParseMetadata(b, c.IdPEntityID)
	if err != nil {
		return nil, fmt.Errorf("idp_metadata: %w", err)
	}
	return e, nil
}

// MetadataURL is the address in idp_metadata, empty if it is a file.
func (c *Config) MetadataURL() string {
	if isURL(c.IdPMetadata) {
		return c.IdPMetadata
	}
	return ""
}

// RawMetadata reads what idp_metadata names, with all its entities.
func (c *Config) RawMetadata(ctx context.Context) ([]byte, error) {
	if c.IdPMetadata == "" {
		return nil, errors.New("missing")
	}
	if isURL(c.IdPMetadata) {
		return Fetch(ctx, c.IdPMetadata)
	}
	return ReadMetadata(c.IdPMetadata)
}

// ReadMetadata reads a file of metadata, with the same size limit as an address.
func ReadMetadata(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // the operator names the file
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return readAll(f)
}

// Dir is the directory of the configuration file.
func (c *Config) Dir() string { return filepath.Dir(c.path) }

// KeyPair reads the key and the certificate of the SP, or makes them if neither file exists.
func (c *Config) KeyPair() (*rsa.PrivateKey, *x509.Certificate, error) {
	keyPEM, errK := os.ReadFile(c.KeyFile)
	certPEM, errC := os.ReadFile(c.CertFile)
	if errors.Is(errK, fs.ErrNotExist) && errors.Is(errC, fs.ErrNotExist) {
		return c.generate()
	}
	if err := errors.Join(errK, errC); err != nil {
		return nil, nil, err
	}
	kb, _ := pem.Decode(keyPEM)
	cb, _ := pem.Decode(certPEM)
	if kb == nil || cb == nil {
		return nil, nil, errors.New("key_file and certificate_file must be PEM")
	}
	key, err := x509.ParsePKCS1PrivateKey(kb.Bytes)
	if err != nil {
		k, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
		if err != nil {
			return nil, nil, fmt.Errorf("key_file: %w", err)
		}
		var ok bool
		if key, ok = k.(*rsa.PrivateKey); !ok {
			return nil, nil, errors.New("key_file: the key must be RSA, to decrypt assertions")
		}
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("certificate_file: %w", err)
	}
	if !key.PublicKey.Equal(cert.PublicKey) {
		return nil, nil, errors.New("certificate_file is not that of key_file")
	}
	return key, cert, nil
}

func (c *Config) generate() (*rsa.PrivateKey, *x509.Certificate, error) {
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	t := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "refeds-mfa-conformance"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(10, 0, 0),
	}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	kb := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	if err := os.WriteFile(c.KeyFile, kb, 0o600); err != nil {
		return nil, nil, err
	}
	cb := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return key, cert, os.WriteFile(c.CertFile, cb, 0o600)
}
