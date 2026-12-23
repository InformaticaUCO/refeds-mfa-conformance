// Package fakeidp is an IdP for the tests: it conforms unless a behaviour makes it breach the profile. It also plays the
// user, who completes some factors and declines the rest.
package fakeidp

import (
	"bytes"
	"compress/flate"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"io"
	"math/big"
	"net/url"
	"slices"
	"sync"
	"time"

	"github.com/beevik/etree"
	"github.com/crewjam/saml/xmlenc"
	dsig "github.com/russellhaering/goxmldsig"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/suite"
)

// EntityID and SSO of the IdP.
const (
	EntityID = "https://idp.example.org/idp"
	SSO      = "https://idp.example.org/sso"
	Single   = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"
)

// Clock that only moves when told to.
type Clock struct {
	mu sync.Mutex
	t  time.Time
}

// NewClock starts at t.
func NewClock(t time.Time) *Clock { return &Clock{t: t} }

// Now returns the time.
func (c *Clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }

// Advance moves the clock.
func (c *Clock) Advance(d time.Duration) { c.mu.Lock(); defer c.mu.Unlock(); c.t = c.t.Add(d) }

// Statement of the assertion to issue. An empty Instant leaves the attribute out.
type Statement struct{ Ref, Instant string }

// Login is what the IdP decides to answer. A behaviour can change any of it.
type Login struct {
	RequestID        string
	Contexts         []string
	Force            bool
	IdP              *IdP
	Start            time.Time // when the request arrived, by the clock of the IdP
	Asked, Completed []suite.Factor
	Status, Second   string
	Statements       []Statement
	NoResponse       bool
}

// Assert replaces the answer by an assertion with these classes and the time of the session.
func (l *Login) Assert(refs ...string) {
	l.Status, l.Second, l.Statements = suite.StatusSuccess, "", nil
	for _, r := range refs {
		l.Statements = append(l.Statements, Statement{r, Stamp(l.IdP.session.first)})
	}
}

// Fail replaces the answer by an error.
func (l *Login) Fail(second string) {
	l.Status, l.Second, l.Statements = "urn:oasis:names:tc:SAML:2.0:status:Responder", second, nil
}

// At sets the time of every statement.
func (l *Login) At(t time.Time) {
	for i := range l.Statements {
		l.Statements[i].Instant = Stamp(t)
	}
}

// Has says that the identifier was requested.
func (l *Login) Has(id string) bool { return slices.Contains(l.Contexts, id) }

// Stamp formats a time as in SAML.
func Stamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

type session struct {
	first    time.Time
	done     []suite.Factor
	verified bool // the authenticator asked for a PIN, fingerprint or face
}

// IdP is one IdP with one browser.
type IdP struct {
	Clock          *Clock
	Offset         time.Duration // of the clock of the IdP
	NoGeneral      bool
	NoPHR          bool
	Remembered     bool                 // the device skips the second factor
	Skip           []suite.Factor       // never asked for
	Decide         func(*Login)         // changes the answer
	Edit           func(*etree.Element) // changes the Response before it is signed
	Tamper         func(string) string  // changes the message once signed
	SignResponse   bool                 // default: only the assertion is signed, and errors are not
	SignNothing    bool
	Encrypt        *x509.Certificate
	SPEntity, ACS  string
	Entity         string // entity ID of this IdP
	key            *rsa.PrivateKey
	cert           *x509.Certificate
	session        session
	n              int
	KeepTimeForced bool // a forced authentication keeps the earlier time

	Passwordless bool          // the authenticator is asked for first, and the password only if it is not enough
	Touch        bool          // the authenticator of the user asks for no PIN, fingerprint or face
	TrustTouch   bool          // breach: such an authenticator counts as two factors
	PauseFirst   time.Duration // that the user makes before the first factor
}

var (
	keyOnce sync.Once
	theKey  *rsa.PrivateKey
	theCert *x509.Certificate
)

// Pair makes a key and a self-signed certificate.
func Pair(cn string) (*rsa.PrivateKey, *x509.Certificate) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	check(err)
	t := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1<<32, 0)}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &k.PublicKey, k)
	check(err)
	c, err := x509.ParseCertificate(der)
	check(err)
	return k, c
}

// New makes a conforming IdP.
func New(clock *Clock, spEntity, acs string) *IdP {
	keyOnce.Do(func() { theKey, theCert = Pair("idp") })
	return &IdP{Entity: EntityID, Clock: clock, SPEntity: spEntity, ACS: acs, key: theKey, cert: theCert}
}

// UseAnotherKey signs from now on with a key that is not in the metadata.
func (p *IdP) UseAnotherKey() { p.key, p.cert = Pair("other") }

// RenewCertificate signs from now on with another certificate of the same key.
func (p *IdP) RenewCertificate() {
	c := *p.cert
	c.SerialNumber = big.NewInt(2)
	der, err := x509.CreateCertificate(rand.Reader, &c, &c, &p.key.PublicKey, p.key)
	check(err)
	p.cert, err = x509.ParseCertificate(der)
	check(err)
}

// Metadata of the IdP.
func (p *IdP) Metadata() []byte {
	return fmt.Appendf(nil, `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="%s"><IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" errorURL="https://idp.example.org/error"><KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>%s</X509Certificate></X509Data></KeyInfo></KeyDescriptor><SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="%s"/></IDPSSODescriptor></EntityDescriptor>`,
		p.Entity, base64.StdEncoding.EncodeToString(p.cert.Raw), SSO)
}

func (p *IdP) now() time.Time { return p.Clock.Now().Add(p.Offset) }

// SignIn follows the redirect of the SP. The user completes the factors in do and declines the others; pause is the time
// between the first and the next.
func (p *IdP) SignIn(redirect string, do []suite.Factor, pause time.Duration) (l *Login, samlResponse, relayState string) {
	u, err := url.Parse(redirect)
	check(err)
	b, err := base64.StdEncoding.DecodeString(u.Query().Get("SAMLRequest"))
	check(err)
	b, err = io.ReadAll(flate.NewReader(bytes.NewReader(b)))
	check(err)
	doc := etree.NewDocument()
	check(doc.ReadFromBytes(b))
	req := doc.Root()
	l = &Login{RequestID: req.SelectAttrValue("ID", ""), Force: req.SelectAttrValue("ForceAuthn", "") == "true", IdP: p, Start: p.now()}
	for _, r := range req.FindElements(".//AuthnContextClassRef") {
		l.Contexts = append(l.Contexts, r.Text())
	}

	p.authenticate(l, do, pause)
	if p.Decide != nil {
		p.Decide(l)
	}
	p.Clock.Advance(time.Second)
	if l.NoResponse {
		return l, "", ""
	}
	return l, base64.StdEncoding.EncodeToString([]byte(p.message(l))), u.Query().Get("RelayState")
}

func (p *IdP) authenticate(l *Login, do []suite.Factor, pause time.Duration) {
	var now []suite.Factor // done, as far as this request is concerned
	verified := false
	if !l.Force {
		now, verified = slices.Clone(p.session.done), p.session.verified
	}
	ask := func(f suite.Factor) {
		if slices.Contains(now, f) || slices.Contains(p.Skip, f) {
			return
		}
		if len(l.Completed) > 0 {
			p.Clock.Advance(pause)
		} else if len(l.Asked) == 0 {
			p.Clock.Advance(p.PauseFirst)
		}
		p.Clock.Advance(time.Second)
		l.Asked = append(l.Asked, f)
		if !slices.Contains(do, f) {
			return
		}
		l.Completed = append(l.Completed, f)
		now = append(now, f)
		if p.session.first.IsZero() || l.Force && len(l.Completed) == 1 && !p.KeepTimeForced {
			p.session.first = p.now()
		}
		p.session.done = append(p.session.done, f)
		if f == suite.PHRFactor && !p.Touch {
			verified, p.session.verified = true, true
		}
	}
	hasPHR := func() bool {
		return slices.Contains(now, suite.PHRFactor) && (slices.Contains(now, suite.Password) || verified || p.TrustTouch)
	}

	if p.Passwordless && !slices.Contains(now, suite.Password) && slices.Contains(do, suite.PHRFactor) {
		ask(suite.PHRFactor)
	}
	if !hasPHR() && (len(l.Contexts) > 0 || !slices.Contains(now, suite.PHRFactor)) {
		ask(suite.Password)
	}
	wantGeneral, wantPHR := l.Has(suite.GeneralID) && (!p.NoGeneral || !p.NoPHR), l.Has(suite.PHRID) && !p.NoPHR
	switch {
	case wantPHR && !wantGeneral:
		ask(suite.PHRFactor)
	case wantGeneral && !hasPHR() && !slices.Contains(now, suite.SecondFactor) && !p.Remembered:
		if p.NoGeneral || slices.Contains(do, suite.PHRFactor) {
			ask(suite.PHRFactor)
		} else {
			ask(suite.SecondFactor)
		}
	}
	switch {
	case len(l.Contexts) == 0 && (slices.Contains(now, suite.Password) || slices.Contains(now, suite.PHRFactor)):
		l.Assert(Single)
	case wantGeneral && (hasPHR() || slices.Contains(now, suite.Password) && (slices.Contains(now, suite.SecondFactor) || p.Remembered)):
		l.Assert(suite.GeneralID)
	case wantPHR && hasPHR():
		l.Assert(suite.PHRID)
	default:
		l.Fail(suite.StatusNoAuthnContext)
	}
}

func (p *IdP) message(l *Login) string {
	p.n++
	now := p.now()
	doc := etree.NewDocument()
	second := ""
	if l.Second != "" {
		second = `<samlp:StatusCode Value="` + l.Second + `"/>`
	}
	check(doc.ReadFromString(fmt.Sprintf(`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="r%d" Version="2.0" InResponseTo="%s" Destination="%s" IssueInstant="%s"><saml:Issuer>%s</saml:Issuer><samlp:Status><samlp:StatusCode Value="%s">%s</samlp:StatusCode></samlp:Status></samlp:Response>`,
		p.n, l.RequestID, p.ACS, Stamp(now), p.Entity, l.Status, second)))
	r := doc.Root()
	if len(l.Statements) > 0 {
		r.AddChild(p.assertion(l, now))
	}
	if p.Edit != nil {
		p.Edit(r)
	}
	for i, c := range r.Child {
		a, ok := c.(*etree.Element)
		if !ok || a.Tag != "Assertion" {
			continue
		}
		a = a.Copy()
		if !p.SignNothing && !p.SignResponse {
			a = p.sign(a)
		}
		if p.Encrypt != nil {
			d := etree.NewDocument()
			d.SetRoot(a)
			b, err := d.WriteToBytes()
			check(err)
			e := xmlenc.OAEP()
			e.BlockCipher = xmlenc.AES128GCM
			x, err := e.Encrypt(p.Encrypt, b, nil)
			check(err)
			a = etree.NewElement("saml:EncryptedAssertion")
			a.AddChild(x)
		}
		r.RemoveChildAt(i)
		r.InsertChildAt(i, a)
	}
	if p.SignResponse {
		r = p.sign(r)
	}
	out := etree.NewDocument()
	out.SetRoot(r)
	s, err := out.WriteToString()
	check(err)
	if p.Tamper != nil {
		s = p.Tamper(s)
	}
	return s
}

func (p *IdP) assertion(l *Login, now time.Time) *etree.Element {
	sts := ""
	for _, s := range l.Statements {
		at := ""
		if s.Instant != "" {
			at = ` AuthnInstant="` + s.Instant + `"`
		}
		sts += `<saml:AuthnStatement` + at + `><saml:AuthnContext><saml:AuthnContextClassRef>` + s.Ref + `</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>`
	}
	d := etree.NewDocument()
	check(d.ReadFromString(fmt.Sprintf(`<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="a%d" Version="2.0" IssueInstant="%s"><saml:Issuer>%s</saml:Issuer><saml:Subject><saml:NameID>user</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="%s" Recipient="%s" NotOnOrAfter="%s"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="%s" NotOnOrAfter="%s"><saml:AudienceRestriction><saml:Audience>%s</saml:Audience></saml:AudienceRestriction></saml:Conditions>%s</saml:Assertion>`,
		p.n, Stamp(now), p.Entity, l.RequestID, p.ACS, Stamp(now.Add(5*time.Minute)), Stamp(now.Add(-time.Minute)), Stamp(now.Add(5*time.Minute)), p.SPEntity, sts)))
	return d.Root()
}

func (p *IdP) sign(el *etree.Element) *etree.Element {
	c := dsig.NewDefaultSigningContext(dsig.TLSCertKeyStore(tls.Certificate{Certificate: [][]byte{p.cert.Raw}, PrivateKey: p.key}))
	c.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	s, err := c.SignEnveloped(el)
	check(err)
	sig := s.RemoveChildAt(len(s.Child) - 1) // the schema wants it after the Issuer
	s.InsertChildAt(1, sig)
	return s
}

// FreshBrowser forgets the session.
func (p *IdP) FreshBrowser() { p.session = session{} }

// SessionStart is the time of the first factor of the session.
func (p *IdP) SessionStart() time.Time { return p.session.first }

func check(err error) {
	if err != nil {
		panic(err)
	}
}
