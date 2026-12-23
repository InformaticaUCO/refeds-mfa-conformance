package sp

import (
	"encoding/base64"
	"encoding/xml"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/crewjam/saml"
	"github.com/crewjam/saml/samlsp"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/fakeidp"
	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/suite"
)

const (
	entity = "https://sp.example.org/sp"
	acs    = "https://sp.example.org/saml/acs"
)

func setup(t *testing.T, change func(*Options)) (*SP, *fakeidp.IdP) {
	t.Helper()
	idp := fakeidp.New(fakeidp.NewClock(time.Now()), entity, acs)
	md, err := samlsp.ParseMetadata(idp.Metadata())
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(acs)
	key, cert := fakeidp.Pair("sp")
	o := Options{EntityID: entity, ACS: *u, Key: key, Certificate: cert, IdP: md}
	if change != nil {
		change(&o)
	}
	s, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	return s, idp
}

func read(t *testing.T, s *SP, idp *fakeidp.IdP) *suite.Observation {
	t.Helper()
	req, err := s.NewRequest(suite.General, false, "relay", idp.Clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	_, msg, relay := idp.SignIn(req.Redirect, []suite.Factor{suite.Password, suite.SecondFactor}, 0)
	if relay != "relay" {
		t.Errorf("RelayState %q", relay)
	}
	return s.Read(msg, req.ID, idp.Clock.Now())
}

func TestRequests(t *testing.T) {
	s, _ := setup(t, nil)
	for _, tt := range []struct {
		kind  suite.Request
		force bool
	}{{suite.None, false}, {suite.General, false}, {suite.PHR, true}, {suite.GeneralPHR, false}, {suite.UnknownKind, false}} {
		req, err := s.NewRequest(tt.kind, tt.force, "x", time.Now())
		if err != nil {
			t.Fatal(err)
		}
		var got saml.AuthnRequest
		if err := xml.Unmarshal([]byte(req.XML), &got); err != nil {
			t.Fatal(err)
		}
		if got.NameIDPolicy != nil || got.IsPassive != nil || got.ID != req.ID {
			t.Errorf("%s: %s", tt.kind, req.XML)
		}
		if (got.ForceAuthn != nil) != tt.force {
			t.Errorf("%s: ForceAuthn %v", tt.kind, got.ForceAuthn)
		}
		if tt.kind == suite.None {
			if got.RequestedAuthnContext != nil {
				t.Errorf("none has a context")
			}
			continue
		}
		if c := got.RequestedAuthnContext; c.Comparison != "exact" || strings.Join(c.ClassRefs(), " ") != strings.Join(tt.kind.Contexts(), " ") {
			t.Errorf("%s: %+v", tt.kind, c)
		}
	}
}

func TestSignedRequests(t *testing.T) {
	yes := true
	s, _ := setup(t, func(o *Options) { o.IdP.IDPSSODescriptors[0].WantAuthnRequestsSigned = &yes })
	req, err := s.NewRequest(suite.General, false, "x", time.Now())
	if err != nil || !strings.Contains(req.Redirect, "Signature=") {
		t.Errorf("redirect not signed: %v", err)
	}
	s, _ = setup(t, func(o *Options) {
		o.SignRequests = true
		o.IdP.IDPSSODescriptors[0].SingleSignOnServices[0].Binding = saml.HTTPPostBinding
	})
	req, err = s.NewRequest(suite.General, false, "x", time.Now())
	if err != nil || req.Redirect != "" || !strings.Contains(req.XML, "SignatureValue") || strings.Contains(req.XML, "NameIDPolicy") {
		t.Errorf("POST: %v %s", err, req.XML)
	}
	if f := string(req.Form("n0nce")); !strings.Contains(f, `nonce="n0nce"`) || !strings.Contains(f, fakeidp.SSO) {
		t.Errorf("form %s", f)
	}
}

func TestMetadataOfTheSP(t *testing.T) {
	s, _ := setup(t, nil)
	b, err := s.Metadata()
	if err != nil {
		t.Fatal(err)
	}
	if m := string(b); !strings.Contains(m, acs) || strings.Contains(m, "HTTP-Artifact") || strings.Contains(m, "validUntil") || !strings.Contains(m, entity) {
		t.Error(m)
	}
	if s.ErrorURL() != "https://idp.example.org/error" {
		t.Error(s.ErrorURL())
	}
}

func TestIncompleteMetadata(t *testing.T) {
	for name, change := range map[string]func(*saml.EntityDescriptor){
		"no certificate": func(e *saml.EntityDescriptor) { e.IDPSSODescriptors[0].KeyDescriptors = nil },
		"no endpoint":    func(e *saml.EntityDescriptor) { e.IDPSSODescriptors[0].SingleSignOnServices = nil },
	} {
		_, idp := setup(t, nil)
		md, _ := samlsp.ParseMetadata(idp.Metadata())
		change(md)
		if _, err := New(Options{IdP: md}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Everything the library would hide, with every way to sign.
func TestReadsAll(t *testing.T) {
	second := func(r *etree.Element) {
		a := r.FindElement("./Assertion").Copy()
		a.CreateAttr("ID", "second")
		a.FindElement(".//AuthnContextClassRef").SetText(suite.PHRID)
		r.AddChild(a)
	}
	for name, sign := range map[string]func(*fakeidp.IdP, *SP){
		"assertion signed": func(*fakeidp.IdP, *SP) {},
		"response signed":  func(p *fakeidp.IdP, _ *SP) { p.SignResponse = true },
		"encrypted":        func(p *fakeidp.IdP, s *SP) { p.Encrypt = s.base.Certificate },
		"encrypted, response signed": func(p *fakeidp.IdP, s *SP) {
			p.Encrypt, p.SignResponse = s.base.Certificate, true
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, idp := setup(t, nil)
			sign(idp, s)
			idp.Edit = second
			o := read(t, s, idp)
			if o.Refusal != "" || o.Assertions != 2 || len(o.Statements) != 2 || o.Statements[1].ClassRefs[0] != suite.PHRID {
				t.Errorf("two assertions: %+v", o)
			}

			idp.Edit = nil
			idp.Decide = func(l *fakeidp.Login) {
				l.Statements = []fakeidp.Statement{{Ref: suite.GeneralID}, {Ref: "b", Instant: "nonsense"}}
			}
			o = read(t, s, idp)
			if o.Refusal != "" || len(o.Statements) != 2 || o.Statements[0].Instant != nil || o.Statements[1].AuthnInstant != "nonsense" {
				t.Errorf("bad times: %+v", o)
			}

			idp.Decide = func(l *fakeidp.Login) { l.Status, l.Second = "urn:e", "urn:second" }
			o = read(t, s, idp)
			if o.Refusal != "" || o.Status != "urn:e" || o.SecondStatus != "urn:second" || len(o.Statements) != 1 {
				t.Errorf("error with an assertion: %+v", o)
			}
		})
	}
}

// If one assertion is not for this SP, the response is refused: the library would drop it in silence.
func TestOneBadAssertion(t *testing.T) {
	s, idp := setup(t, nil)
	idp.SignResponse = true
	idp.Edit = func(r *etree.Element) {
		a := r.FindElement("./Assertion").Copy()
		a.CreateAttr("ID", "second")
		a.FindElement(".//SubjectConfirmationData").CreateAttr("Recipient", "https://other.example.org/acs")
		r.AddChild(a)
	}
	if o := read(t, s, idp); !strings.Contains(o.Refusal, "SubjectConfirmation") {
		t.Errorf("%+v", o)
	}
}

// The IssueInstant of an unsigned Response proves nothing: that of the signed assertion is used.
func TestTimeComesFromWhatIsSigned(t *testing.T) {
	s, idp := setup(t, nil)
	idp.Tamper = func(m string) string {
		i := strings.Index(m, `IssueInstant="`) + len(`IssueInstant="`)
		return m[:i] + "2001-01-01T00:00:00Z" + m[i+20:]
	}
	if o := read(t, s, idp); len(o.Statements) != 1 && o.Refusal == "" || o.IssueInstant.Year() == 2001 {
		t.Errorf("%+v", o)
	}
}

func TestErrorsWithoutAttributes(t *testing.T) {
	for _, attr := range []string{"Destination", "InResponseTo"} {
		s, idp := setup(t, nil)
		idp.SignResponse = true
		idp.Decide = func(l *fakeidp.Login) { l.Fail(suite.StatusNoAuthnContext) }
		idp.Edit = func(r *etree.Element) { r.RemoveAttr(attr) }
		if o := read(t, s, idp); o.Refusal != "" || o.SecondStatus != suite.StatusNoAuthnContext || len(o.Notes) == 0 {
			t.Errorf("%s: %+v", attr, o)
		}
	}
}

// Attacks on the signature must never yield a statement.
func TestSignatureAttacks(t *testing.T) {
	evil := func(s string) string { return strings.Replace(s, suite.GeneralID, suite.PHRID, 1) }
	for name, tamper := range map[string]func(string) string{
		"content changed": evil,
		"unsigned copy put first": func(s string) string {
			i := strings.Index(s, "<saml:Assertion")
			a := s[i:strings.Index(s, "</samlp:Response>")]
			sig := a[strings.Index(a, "<ds:Signature"):strings.Index(a, "</ds:Signature>")] + "</ds:Signature>"
			return s[:i] + evil(strings.Replace(a, sig, "", 1)) + s[i:]
		},
		"signed assertion wrapped in another": func(s string) string {
			i := strings.Index(s, "<saml:Assertion")
			a := s[i:strings.Index(s, "</samlp:Response>")]
			sig := a[strings.Index(a, "<ds:Signature"):strings.Index(a, "</ds:Signature>")] + "</ds:Signature>"
			outer := evil(strings.Replace(a, sig, sig+"<saml:Advice>"+strings.Replace(a, sig, "", 1)+"</saml:Advice>", 1))
			return s[:i] + strings.Replace(outer, `ID="a`, `ID="evil`, 1) + "</samlp:Response>"
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, idp := setup(t, nil)
			idp.Tamper = tamper
			if o := read(t, s, idp); o.Refusal == "" || len(o.Statements) > 0 {
				t.Errorf("%+v", o)
			}
		})
	}
	s, idp := setup(t, nil)
	other, _ := setup(t, func(o *Options) {
		_, c := fakeidp.Pair("other")
		o.IdP.IDPSSODescriptors[0].KeyDescriptors[0].KeyInfo.X509Data.X509Certificates[0].Data = base64.StdEncoding.EncodeToString(c.Raw)
	})
	if o := read(t, other, idp); o.Refusal == "" {
		t.Error("signature with a key that is not in the metadata accepted")
	}
	// Key rollover: the right key among several.
	s.certs = append(append(s.certs[:0:0], other.certs...), s.certs...)
	if o := read(t, s, idp); o.Refusal != "" {
		t.Errorf("second key of the metadata: %s", o.Refusal)
	}
}

func FuzzRead(f *testing.F) {
	key, cert := fakeidp.Pair("sp")
	idp := fakeidp.New(fakeidp.NewClock(time.Now()), entity, acs)
	md, err := samlsp.ParseMetadata(idp.Metadata())
	if err != nil {
		f.Fatal(err)
	}
	u, _ := url.Parse(acs)
	s, err := New(Options{EntityID: entity, ACS: *u, Key: key, Certificate: cert, IdP: md})
	if err != nil {
		f.Fatal(err)
	}
	f.Add([]byte(`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" Version="2.0"><samlp:Status><samlp:StatusCode Value="x"/></samlp:Status></samlp:Response>`))
	f.Add([]byte(`<a xmlns:x="y"><x:b/></a>`))
	f.Fuzz(func(t *testing.T, b []byte) {
		if o := s.Read(base64.StdEncoding.EncodeToString(b), "id", time.Now()); len(o.Statements) > 0 {
			t.Error("statement without a signature")
		}
	})
}
