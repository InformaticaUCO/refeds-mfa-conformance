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
	"io"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/samlsp"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/suite"
)

const maxMetadata = 10 << 20

// Config is the content of the file. Relative paths start at its directory.
type Config struct {
	Listen       string             `json:"listen"`
	BaseURL      string             `json:"base_url"`
	EntityID     string             `json:"entity_id"`
	IdPMetadata  string             `json:"idp_metadata"`
	IdPEntityID  string             `json:"idp_entity_id"`
	KeyFile      string             `json:"key_file"`
	CertFile     string             `json:"certificate_file"`
	SignRequests bool               `json:"sign_requests"`
	Declarations suite.Declarations `json:"declarations"`
	Tolerance    string             `json:"clock_tolerance"`
	ReportDir    string             `json:"report_dir"`

	Base      *url.URL      `json:"-"`
	Allowance time.Duration `json:"-"`
	RunsDir   string        `json:"-"` // of the saved reports, beside the file
}

// Load reads and checks the file, and makes its paths absolute.
func Load(path string) (*Config, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(path) //nolint:gosec // the operator names the file
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	c := &Config{Listen: "127.0.0.1:8642", KeyFile: "sp-key.pem", CertFile: "sp-cert.pem", Tolerance: "60s", ReportDir: "report"}
	d := json.NewDecoder(f)
	d.DisallowUnknownFields()
	if err := d.Decode(c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if c.Base, err = url.Parse(strings.TrimSuffix(c.BaseURL, "/")); err != nil || c.Base.Host == "" || c.Base.Path != "" ||
		c.Base.Scheme != "http" && c.Base.Scheme != "https" {
		return nil, fmt.Errorf("base_url: %q is not an http or https URL without a path", c.BaseURL)
	}
	if c.EntityID == "" {
		c.EntityID = c.Base.JoinPath("saml", "metadata").String()
	}
	if c.Allowance, err = time.ParseDuration(c.Tolerance); err != nil || c.Allowance < 0 {
		return nil, fmt.Errorf("clock_tolerance: %q is not a duration such as \"60s\"", c.Tolerance)
	}
	dir := filepath.Dir(path)
	c.RunsDir = within(dir, "runs")
	for _, p := range []*string{&c.KeyFile, &c.CertFile, &c.ReportDir} {
		*p = within(dir, *p)
	}
	if c.IdPMetadata != "" && !isURL(c.IdPMetadata) {
		c.IdPMetadata = within(dir, c.IdPMetadata)
	}
	return c, nil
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

// Metadata reads the metadata of the IdP from its file or URL.
func (c *Config) Metadata(ctx context.Context) (*saml.EntityDescriptor, error) {
	if c.IdPMetadata == "" {
		return nil, errors.New("idp_metadata: missing")
	}
	b, err := c.readMetadata(ctx)
	if err != nil {
		return nil, fmt.Errorf("idp_metadata: %w", err)
	}
	if len(b) > maxMetadata {
		return nil, fmt.Errorf("idp_metadata: larger than %d MiB", maxMetadata>>20)
	}
	var e *saml.EntityDescriptor
	if c.IdPEntityID != "" {
		e, err = samlsp.ParseMetadataByEntityID(b, c.IdPEntityID)
	} else {
		e, err = samlsp.ParseMetadata(b)
	}
	if err != nil {
		return nil, fmt.Errorf("idp_metadata: %w", err)
	}
	return e, nil
}

func (c *Config) readMetadata(ctx context.Context) ([]byte, error) {
	if !isURL(c.IdPMetadata) {
		f, err := os.Open(c.IdPMetadata)
		if err != nil {
			return nil, err
		}
		defer func() { _ = f.Close() }()
		return io.ReadAll(io.LimitReader(f, maxMetadata+1))
	}
	// The keys to trust come from here, so it has to be https, or this same machine.
	safe := func(u *url.URL) error {
		if ip := net.ParseIP(u.Hostname()); u.Scheme == "https" || u.Hostname() == "localhost" || ip != nil && ip.IsLoopback() {
			return nil
		}
		return fmt.Errorf("%s is not https", u.Redacted())
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.IdPMetadata, nil)
	if err != nil {
		return nil, err
	}
	if err := safe(req.URL); err != nil {
		return nil, err
	}
	client := http.Client{Timeout: 30 * time.Second, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) > 5 {
			return errors.New("too many redirects")
		}
		return safe(r.URL)
	}}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the server answered %s", resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxMetadata+1))
}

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
