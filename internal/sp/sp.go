// Package sp is the test service provider: it builds the requests and reads what the IdP answers without losing any of it.
package sp

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/beevik/etree"
	"github.com/crewjam/saml"
	dsig "github.com/russellhaering/goxmldsig"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/suite"
)

// SP speaks SAML to one IdP. It is never changed.
type SP struct {
	options Options
	idpXML  []byte
	base    saml.ServiceProvider
	key     *rsa.PrivateKey
	certs   []*x509.Certificate
	sign    bool
}

// Options of the SP.
type Options struct {
	EntityID     string
	ACS          url.URL
	Metadata     url.URL
	Key          *rsa.PrivateKey
	Certificate  *x509.Certificate
	IdP          *saml.EntityDescriptor
	SignRequests bool // also when the metadata of the IdP does not ask for it
}

func (o Options) provider() saml.ServiceProvider {
	return saml.ServiceProvider{
		EntityID: o.EntityID, AcsURL: o.ACS, MetadataURL: o.Metadata, Key: o.Key, Certificate: o.Certificate,
		IDPMetadata:                      o.IdP,
		AssertionConsumerServiceBindings: []string{saml.HTTPPostBinding},
		// By default it expires in two days, too soon for an IdP that registers the SP from a file.
		MetadataOmitValidUntil: true,
		// In metadata, a certificate is only a container for a key.
		IgnoreCertificateExpiry: true,
	}
}

func (o Options) signs() bool {
	return o.SignRequests || o.IdP != nil && slices.ContainsFunc(o.IdP.IDPSSODescriptors, func(d saml.IDPSSODescriptor) bool {
		return d.WantAuthnRequestsSigned != nil && *d.WantAuthnRequestsSigned
	})
}

// MetadataXML is the metadata of the SP, to register it at the IdP. It does not need the metadata of the IdP.
func (o Options) MetadataXML() ([]byte, error) {
	p := o.provider()
	p.SignatureMethod = dsig.RSASHA256SignatureMethod // publishes the key for signing too, in case it is turned on later
	md := p.Metadata()
	signs := o.signs()
	md.SPSSODescriptors[0].AuthnRequestsSigned = &signs
	b, err := xml.MarshalIndent(md, "", "  ")
	return append([]byte(xml.Header), b...), err
}

// New checks that the metadata of the IdP is enough to work with. Without an IdP, the SP only gives its own metadata.
func New(o Options) (*SP, error) {
	s := &SP{options: o, key: o.Key, sign: o.signs(), base: o.provider()}
	if o.IdP == nil {
		return s, nil
	}
	if len(o.IdP.IDPSSODescriptors) == 0 {
		return nil, errors.New("the metadata is not of an IdP")
	}
	var err error
	if s.idpXML, err = xml.Marshal(o.IdP); err != nil {
		return nil, fmt.Errorf("metadata of the IdP: %w", err)
	}
	for _, d := range o.IdP.IDPSSODescriptors {
		for _, k := range d.KeyDescriptors {
			if k.Use != "signing" && k.Use != "" {
				continue
			}
			for _, c := range k.KeyInfo.X509Data.X509Certificates {
				der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(c.Data), ""))
				if err != nil {
					return nil, fmt.Errorf("signing certificate of the IdP: %w", err)
				}
				cert, err := x509.ParseCertificate(der)
				if err != nil {
					return nil, fmt.Errorf("signing certificate of the IdP: %w", err)
				}
				cert.NotBefore, cert.NotAfter = time.Time{}, time.Date(9999, 12, 31, 0, 0, 0, 0, time.UTC)
				s.certs = append(s.certs, cert)
			}
		}
	}
	if len(s.certs) == 0 {
		return nil, errors.New("the metadata of the IdP has no signing certificate")
	}
	if loc, _ := s.endpoint(); loc == "" {
		return nil, errors.New("the metadata of the IdP has no SingleSignOnService with HTTP-Redirect or HTTP-POST")
	}
	return s, nil
}

// With returns the same SP for another IdP.
func (s *SP) With(idp *saml.EntityDescriptor, signRequests bool) (*SP, error) {
	o := s.options
	o.IdP, o.SignRequests = idp, signRequests
	return New(o)
}

// IdP is the entity ID of the IdP, empty if there is none.
func (s *SP) IdP() string {
	if s.options.IdP == nil {
		return ""
	}
	return s.options.IdP.EntityID
}

// IdPDescriptor is the parsed metadata of the IdP, nil if there is none.
func (s *SP) IdPDescriptor() *saml.EntityDescriptor { return s.options.IdP }

// IdPMetadata has only the IdP, even if it came with others.
func (s *SP) IdPMetadata() []byte { return s.idpXML }

// Signs says that the requests are signed, whoever asked for it.
func (s *SP) Signs() bool { return s.sign }

// SignRequests says that the operator asked for signed requests. The IdP may ask for them too.
func (s *SP) SignRequests() bool { return s.options.SignRequests }

func (s *SP) endpoint() (location, binding string) {
	for _, b := range []string{saml.HTTPRedirectBinding, saml.HTTPPostBinding} {
		if l := s.base.GetSSOBindingLocation(b); l != "" {
			return l, b
		}
	}
	return "", ""
}

// ErrorURL of the metadata of the IdP.
func (s *SP) ErrorURL() string {
	if s.options.IdP == nil {
		return ""
	}
	for _, d := range s.base.IDPMetadata.IDPSSODescriptors {
		if d.ErrorURL != "" {
			return d.ErrorURL
		}
	}
	return ""
}

// EntityID of the SP.
func (s *SP) EntityID() string { return s.options.EntityID }

// ACS is the address that receives the responses.
func (s *SP) ACS() string { return s.options.ACS.String() }

// Metadata of the SP, to register it at the IdP.
func (s *SP) Metadata() ([]byte, error) { return s.options.MetadataXML() }

// Request ready to send: by redirect if Redirect is not empty, otherwise with the form.
type Request struct {
	ID, XML  string
	Redirect string
	Form     func(nonce string) []byte
}

// NewRequest builds the AuthnRequest of a step.
func (s *SP) NewRequest(kind suite.Request, force bool, relayState string, now time.Time) (*Request, error) {
	sp := s.base
	sp.Clock = dsig.NewFakeClockAt(now)
	if refs := kind.Contexts(); refs != nil {
		sp.RequestedAuthnContext = &saml.RequestedAuthnContext{Comparison: "exact", AuthnContextClassRefs: refs}
	}
	if force {
		sp.ForceAuthn = &force
	}
	location, binding := s.endpoint()
	req, err := sp.MakeAuthenticationRequest(location, binding, saml.HTTPPostBinding)
	if err != nil {
		return nil, err
	}
	// The library always asks for a NameID policy, which can cause errors that have nothing to do with the profile.
	req.NameIDPolicy = nil
	if s.sign {
		sp.SignatureMethod = dsig.RSASHA256SignatureMethod
	}
	out := &Request{ID: req.ID}
	if binding == saml.HTTPRedirectBinding {
		u, err := req.Redirect(relayState, &sp)
		if err != nil {
			return nil, err
		}
		out.Redirect = u.String()
	} else {
		if s.sign {
			if err := sp.SignAuthnRequest(req); err != nil {
				return nil, err
			}
		}
		out.Form = func(nonce string) []byte { return req.PostWithNonce(relayState, nonce) }
	}
	doc := etree.NewDocument()
	doc.SetRoot(req.Element())
	out.XML, err = doc.WriteToString()
	return out, err
}
