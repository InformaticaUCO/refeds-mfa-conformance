package sp

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/crewjam/saml"
	"github.com/crewjam/saml/samlsp"
	"github.com/crewjam/saml/xmlenc"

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
	doc := etree.NewDocument()
	if err := doc.ReadFromString(req.XML); err != nil {
		t.Fatal(err)
	}
	if _, err := (&SP{certs: []*x509.Certificate{s.base.Certificate}}).verify(doc.Root()); err != nil {
		t.Errorf("signature of the posted request: %v", err)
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

func TestMetadataSaysIfRequestsAreSigned(t *testing.T) {
	yes := true
	for name, tt := range map[string]struct {
		change func(*Options)
		signed string
	}{
		"no":           {func(*Options) {}, "false"},
		"configured":   {func(o *Options) { o.SignRequests = true }, "true"},
		"the IdP asks": {func(o *Options) { o.IdP.IDPSSODescriptors[0].WantAuthnRequestsSigned = &yes }, "true"},
		"no IdP yet":   {func(o *Options) { o.IdP = nil }, "false"},
	} {
		_, idp := setup(t, nil)
		md, _ := samlsp.ParseMetadata(idp.Metadata())
		key, cert := fakeidp.Pair("sp")
		o := Options{EntityID: entity, Key: key, Certificate: cert, IdP: md}
		tt.change(&o)
		b, err := o.MetadataXML()
		if m := string(b); err != nil || !strings.Contains(m, `AuthnRequestsSigned="`+tt.signed+`"`) || !strings.Contains(m, `use="signing"`) || !strings.Contains(m, `use="encryption"`) {
			t.Errorf("%s: %v %s", name, err, m)
		}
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

func edit(path string, f func(*etree.Element)) func(*etree.Element) {
	return func(r *etree.Element) { f(r.FindElement(path)) }
}

func set(path, attr, v string) func(*etree.Element) {
	return edit(path, func(e *etree.Element) { e.CreateAttr(attr, v) })
}

func unset(path, attr string) func(*etree.Element) {
	return edit(path, func(e *etree.Element) { e.RemoveAttr(attr) })
}

// foreign puts the name of another entity in the element.
func foreign(path string) func(*etree.Element) {
	return edit(path, func(e *etree.Element) { e.SetText(other) })
}

func remove(path string) func(*etree.Element) {
	return edit(path, func(e *etree.Element) { e.Parent().RemoveChild(e) })
}

// twice copies the element after itself, and changes the copy.
func twice(path string, change func(*etree.Element)) func(*etree.Element) {
	return edit(path, func(e *etree.Element) {
		c := e.Copy()
		change(c)
		e.Parent().InsertChildAt(e.Index()+1, c)
	})
}

func same(*etree.Element) {}

const (
	notIdentified = "it is not signed and does not name"
	success       = "success"
	bare          = "bare" // Success without an assertion
	failed        = "error"
	other         = "https://other.example.org"
)

func answer(kind string) func(*fakeidp.Login) {
	return func(l *fakeidp.Login) {
		switch kind {
		case bare:
			l.Assert()
		case failed:
			l.Fail(suite.StatusNoAuthnContext)
		}
	}
}

// Each fault has its own reason, so that no other check, nor the library, can hide that one is missing.
func TestRefusals(t *testing.T) {
	hour := func(d time.Duration) string { return fakeidp.Stamp(time.Now().Add(d)) }
	for _, tt := range []struct {
		name   string
		kind   string
		signed bool // the Response
		edit   func(*etree.Element)
		want   string // empty: not refused
	}{
		{"destination", success, true, set(".", "Destination", other), "the Destination of the response is"},
		{"destination of an error", failed, true, set(".", "Destination", other), "the Destination of the response is"},
		{"issuer of the Response", success, true, foreign("./Issuer"), "the response was issued by"},
		{"issuer of an error", failed, true, foreign("./Issuer"), "the response was issued by"},
		{"another request", failed, true, set(".", "InResponseTo", "id-other"), "the response answers another request"},
		{"version", failed, true, set(".", "Version", "1.1"), "SAML version"},

		{"unsigned error, no issuer", failed, false, remove("./Issuer"), notIdentified},
		{"unsigned error, no request", failed, false, unset(".", "InResponseTo"), notIdentified},
		{"unsigned error, another issuer", failed, false, foreign("./Issuer"), "the response was issued by"},
		{"unsigned error, another request", failed, false, set(".", "InResponseTo", "id-other"), "the response answers another request"},
		{"unsigned error", failed, false, same, ""},
		{"unsigned Success without an assertion, no issuer", bare, false, remove("./Issuer"), notIdentified},
		{"unsigned Success without an assertion, no request", bare, false, unset(".", "InResponseTo"), notIdentified},
		{"unsigned Success without an assertion", bare, false, same, ""},
		{"signed error, no issuer", failed, true, remove("./Issuer"), ""},
		{"signed error, no request", failed, true, unset(".", "InResponseTo"), ""},
		{"signed error, no destination", failed, true, unset(".", "Destination"), ""},
		{"signed assertion, no issuer in the Response", success, false, remove("./Issuer"), ""}, // SAML lets it out

		{"two Status", failed, true, twice("./Status", func(e *etree.Element) { e.FindElement("./StatusCode").CreateAttr("Value", suite.StatusSuccess) }), "2 Status elements"},
		{"no Status", failed, true, remove("./Status"), "0 Status elements"},
		{"two StatusCode", failed, true, twice("./Status/StatusCode", same), "StatusCode"},
		{"StatusCode without Value", failed, true, unset("./Status/StatusCode", "Value"), "without Value"},
		{"second StatusCode without Value", failed, true, unset("./Status/StatusCode/StatusCode", "Value"), "without Value"},
		{"two second StatusCode", failed, true, twice("./Status/StatusCode/StatusCode", same), "StatusCode"},
		{"two Issuer", failed, true, twice("./Issuer", same), "2 Issuer elements"},

		{"issuer of the assertion", success, false, foreign("./Assertion/Issuer"), "it was not issued by the IdP"},
		{"no Conditions", success, false, remove(".//Conditions"), "it has no Conditions"},
		{"two Conditions", success, false, twice(".//Conditions", same), "2 Conditions elements"},
		{"two Subject", success, false, twice(".//Subject", same), "2 Subject elements"},
		{"not valid yet", success, false, set(".//Conditions", "NotBefore", hour(time.Hour)), "it is not valid yet"},
		{"expired", success, false, set(".//Conditions", "NotOnOrAfter", hour(-time.Hour)), "it has expired"},
		{"no audience", success, false, remove(".//AudienceRestriction"), "it has no AudienceRestriction"},
		{"another audience", success, false, foreign(".//Audience"), "its audience is not this SP"},
		{"confirmation for another SP", success, false, set(".//SubjectConfirmationData", "Recipient", other), "no bearer SubjectConfirmation"},
		{"confirmation for another request", success, false, set(".//SubjectConfirmationData", "InResponseTo", "id-other"), "no bearer SubjectConfirmation"},
		{"confirmation expired", success, false, set(".//SubjectConfirmationData", "NotOnOrAfter", hour(-time.Hour)), "no bearer SubjectConfirmation"},
		{"confirmation without a limit", success, false, unset(".//SubjectConfirmationData", "NotOnOrAfter"), "no bearer SubjectConfirmation"},
		{"confirmation that is not bearer", success, false, set(".//SubjectConfirmation", "Method", "urn:oasis:names:tc:SAML:2.0:cm:sender-vouches"), "no bearer SubjectConfirmation"},
		{"only the library sees it", success, false, set("./Assertion", "Version", "1.1"), "the SAML library refuses it"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s, idp := setup(t, nil)
			idp.SignResponse, idp.Edit, idp.Decide = tt.signed, tt.edit, answer(tt.kind)
			o := read(t, s, idp)
			if tt.want == "" && o.Refusal != "" || !strings.Contains(o.Refusal, tt.want) {
				t.Errorf("%q, want %q", o.Refusal, tt.want)
			}
			if o.Refusal != "" && len(o.Statements) > 0 && !strings.Contains(o.Refusal, "library") {
				t.Errorf("statements of a refused response: %+v", o.Statements)
			}
		})
	}
}

// The allowance of SAML for clocks, on both ends of the validity.
func TestValidityLimits(t *testing.T) {
	const skew = 180 * time.Second
	for _, tt := range []struct {
		path, attr string
		at         time.Duration // from the IssueInstant
		ok         bool
	}{
		{".//Conditions", "NotBefore", skew, true},
		{".//Conditions", "NotBefore", skew + time.Second, false},
		{".//Conditions", "NotOnOrAfter", -skew + time.Second, true},
		{".//Conditions", "NotOnOrAfter", -skew, false},
		{".//SubjectConfirmationData", "NotOnOrAfter", -skew + time.Second, true},
		{".//SubjectConfirmationData", "NotOnOrAfter", -skew, false},
	} {
		s, idp := setup(t, nil)
		idp.Edit = func(r *etree.Element) {
			issued, err := time.Parse(time.RFC3339, r.FindElement("./Assertion").SelectAttrValue("IssueInstant", ""))
			if err != nil {
				t.Fatal(err)
			}
			set(tt.path, tt.attr, fakeidp.Stamp(issued.Add(tt.at)))(r)
		}
		if o := read(t, s, idp); (o.Refusal == "") != tt.ok || strings.Contains(o.Refusal, "library") {
			t.Errorf("%s %s %v: %q", tt.path, tt.attr, tt.at, o.Refusal)
		}
	}
}

// The validity is that of the clock of the IdP: the gap with ours is a finding, not a fault.
func TestAnyClock(t *testing.T) {
	for _, gap := range []time.Duration{-24 * time.Hour, -100 * time.Second, -59 * time.Second, 59 * time.Second, 200 * time.Second, 24 * time.Hour} {
		s, idp := setup(t, nil)
		idp.Offset = gap
		if o := read(t, s, idp); o.Refusal != "" || len(o.Statements) != 1 {
			t.Errorf("%v: %q", gap, o.Refusal)
		}
	}
}

func TestNotes(t *testing.T) {
	for name, tt := range map[string]struct {
		kind   string
		signed bool
		edit   func(*etree.Element)
		want   string
	}{
		"no destination":    {failed, true, unset(".", "Destination"), "no Destination"},
		"no request":        {failed, true, unset(".", "InResponseTo"), "no InResponseTo"},
		"signed error":      {failed, true, same, "comes from a signed message"},
		"unsigned error":    {failed, false, same, "comes from an unsigned message"},
		"unsigned Success":  {bare, false, same, "comes from an unsigned message"},
		"no AuthnStatement": {success, false, remove(".//AuthnStatement"), "no AuthnStatement"},
		"offset":            {success, false, set(".//AuthnStatement", "AuthnInstant", "2026-01-02T03:04:05+01:00"), "not in UTC"},
		"no time zone":      {success, false, set(".//AuthnStatement", "AuthnInstant", "2026-01-02T03:04:05"), "not in UTC"},
		"nothing to say":    {success, true, same, ""},
	} {
		s, idp := setup(t, nil)
		idp.SignResponse, idp.Edit, idp.Decide = tt.signed, tt.edit, answer(tt.kind)
		o := read(t, s, idp)
		if notes := strings.Join(o.Notes, "; "); o.Refusal != "" || !strings.Contains(notes, tt.want) || tt.want == "" && notes != "" {
			t.Errorf("%s: %q %q", name, o.Refusal, notes)
		}
	}
}

func TestLimits(t *testing.T) {
	wide := func(n int) func(*etree.Element) {
		return func(r *etree.Element) {
			for range n {
				r.CreateElement("x")
			}
		}
	}
	attrs := func(prefix string, n int) func(*etree.Element) {
		return func(r *etree.Element) {
			for i := range n {
				r.CreateAttr(fmt.Sprintf("%s%d", prefix, i), "urn:x")
			}
		}
	}
	for name, tt := range map[string]struct {
		edit func(*etree.Element)
		ok   bool
	}{
		"a large message":        {func(r *etree.Element) { wide(1000)(r); nested(20)(r); attrs("xmlns:p", 40)(r) }, true},
		"elements":               {wide(6000), false},
		"depth":                  {nested(100), false},
		"attributes":             {attrs("p", 200), false},
		"namespace declarations": {attrs("xmlns:p", 200), false},
		"comments": {func(r *etree.Element) {
			for range 11000 {
				r.CreateComment("")
			}
		}, false},
	} {
		s, idp := setup(t, nil)
		idp.Tamper = func(m string) string {
			d := etree.NewDocument()
			if err := d.ReadFromString(m); err != nil {
				t.Fatal(err)
			}
			tt.edit(d.Root())
			m, _ = d.WriteToString()
			return m
		}
		idp.Decide = answer(failed)
		o := read(t, s, idp)
		if (o.Refusal == "") != tt.ok || !tt.ok && !strings.Contains(o.Refusal, "too complex") {
			t.Errorf("%s: %q", name, o.Refusal)
		}
	}
}

// The largest messages the ACS takes must not cost seconds, whatever they are made of.
func TestCostIsBounded(t *testing.T) {
	repeat := func(n int, f func(int) string) string {
		var b strings.Builder
		for i := range n {
			b.WriteString(f(i))
		}
		return b.String()
	}
	ns := func(n int) string { return repeat(n, func(i int) string { return fmt.Sprintf(` xmlns:p%d="u"`, i) }) }
	open := `<samlp:Response xmlns:samlp="` + protocolNS + `" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Version="2.0" ID="r"`
	sig := `<ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:Reference URI="#r"/></ds:SignedInfo><ds:SignatureValue/></ds:Signature>`
	end := `</samlp:Response>`
	for name, tt := range map[string]struct{ msg, want string }{
		"namespaces": {open + ns(90000) + ">" + sig + end, "too complex"},
		"attributes": {open + repeat(90000, func(i int) string { return fmt.Sprintf(` p%d="u"`, i) }) + ">" + sig + end, "too complex"},
		"depth":      {open + ">" + sig + strings.Repeat("<x>", 200000) + strings.Repeat("</x>", 200000) + end, "maximum depth"},
		"elements":   {open + ">" + sig + strings.Repeat("<x/>", 370000) + end, "too complex"},
		"all at the limit": {open + ns(90) + ">" + sig + strings.Repeat("<x"+ns(99)+">", 4) + strings.Repeat("<x>", 40) + strings.Repeat("<x a='b'/>", 4900) +
			strings.Repeat("</x>", 44) + strings.Repeat("a", 1<<20) + end, "signature"},
		"signatures": {open + ">" + strings.Repeat(sig, 900) + end, "signature"},
	} {
		s, _ := setup(t, nil)
		begin := time.Now()
		o := s.Read(base64.StdEncoding.EncodeToString([]byte(tt.msg)), "id", begin)
		d := time.Since(begin)
		t.Logf("%s: %v", name, d)
		if d > 3*time.Second || !strings.Contains(o.Refusal, tt.want) {
			t.Errorf("%s: %v %.80q", name, d, o.Refusal)
		}
	}
}

// What counts is the key of the metadata, not the certificate around it.
func TestRenewedCertificate(t *testing.T) {
	for _, signResponse := range []bool{false, true} {
		for _, encrypt := range []bool{false, true} {
			s, idp := setup(t, nil)
			idp.SignResponse = signResponse
			if encrypt {
				idp.Encrypt = s.base.Certificate
			}
			idp.RenewCertificate()
			if o := read(t, s, idp); o.Refusal != "" || len(o.Statements) != 1 {
				t.Errorf("Response signed %v, encrypted %v: %q", signResponse, encrypt, o.Refusal)
			}
		}
	}
}

func TestSignatureReference(t *testing.T) {
	for name, tamper := range map[string]func(string) string{
		"empty":      func(s string) string { return regexp.MustCompile(`URI="#[^"]*"`).ReplaceAllString(s, `URI=""`) },
		"another ID": func(s string) string { return regexp.MustCompile(`URI="#[^"]*"`).ReplaceAllString(s, `URI="#other"`) },
		"two": func(s string) string {
			return regexp.MustCompile(`(<ds:Reference .*</ds:Reference>)`).ReplaceAllString(s, "$1$1")
		},
		"two signature": func(s string) string {
			return regexp.MustCompile(`(<ds:Signature .*</ds:Signature>)`).ReplaceAllString(s, "$1$1")
		},
	} {
		s, idp := setup(t, nil)
		idp.Tamper = tamper
		if o := read(t, s, idp); !strings.Contains(o.Refusal, "does not reference exactly the element") {
			t.Errorf("%s: %q", name, o.Refusal)
		}
	}
}

// An assertion added next to those the signature covers.
func TestAssertionCount(t *testing.T) {
	s, _ := setup(t, nil)
	el := func(n int) *etree.Element {
		r := etree.NewElement("Response")
		for range n {
			r.CreateElement("Assertion").CreateAttr("xmlns", assertionNS)
		}
		return r
	}
	if _, err := s.assertions(el(2), el(1), true); err == nil || !strings.Contains(err.Error(), "does not cover all") {
		t.Errorf("%v", err)
	}
	if _, err := s.assertions(el(maxAssertions), el(maxAssertions), true); err != nil {
		t.Errorf("%d assertions: %v", maxAssertions, err)
	}
	if _, err := s.assertions(el(maxAssertions+1), el(maxAssertions+1), true); err == nil || !strings.Contains(err.Error(), "more than") {
		t.Errorf("%v", err)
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
	stranger, _ := setup(t, func(o *Options) {
		_, c := fakeidp.Pair("other")
		o.IdP.IDPSSODescriptors[0].KeyDescriptors[0].KeyInfo.X509Data.X509Certificates[0].Data = base64.StdEncoding.EncodeToString(c.Raw)
	})
	if o := read(t, stranger, idp); o.Refusal == "" {
		t.Error("signature with a key that is not in the metadata accepted")
	}
	// Key rollover: the right key among several.
	s.certs = append(append(s.certs[:0:0], stranger.certs...), s.certs...)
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

func TestBudget(t *testing.T) {
	flat := func(n int, add func(*etree.Element)) func(*etree.Element) {
		return func(r *etree.Element) {
			for i := range n {
				if i%2 == 0 { // on two levels, so that the count is of the whole message
					add(r)
				} else {
					add(r.ChildElements()[0])
				}
			}
		}
	}
	spread := func(space, key string, n int) func(*etree.Element) {
		return func(r *etree.Element) {
			for range n {
				a := r.CreateElement("x")
				a.Attr = append(a.Attr, etree.Attr{Space: space, Key: key, Value: "u"})
			}
		}
	}
	for name, tt := range map[string]struct {
		fill func(*etree.Element)
		ok   bool
	}{
		"attributes, limit":           {func(r *etree.Element) { r.Attr = make([]etree.Attr, maxAttributes) }, true},
		"attributes":                  {func(r *etree.Element) { r.Attr = make([]etree.Attr, maxAttributes+1) }, false},
		"elements, limit":             {flat(maxElements-2, func(e *etree.Element) { e.CreateElement("x") }), true},
		"elements":                    {flat(maxElements-1, func(e *etree.Element) { e.CreateElement("x") }), false},
		"nodes, limit":                {flat(maxNodes-1, func(e *etree.Element) { e.CreateComment("") }), true},
		"nodes":                       {flat(maxNodes, func(e *etree.Element) { e.CreateComment("") }), false},
		"prefixes, limit":             {spread("xmlns", "p", maxNamespaces), true},
		"prefixes":                    {spread("xmlns", "p", maxNamespaces+1), false},
		"default namespaces, limit":   {spread("", "xmlns", maxNamespaces), true},
		"default namespaces":          {spread("", "xmlns", maxNamespaces+1), false},
		"attributes of many elements": {spread("", "a", maxNamespaces+1), true},
		"depth, limit":                {nested(maxDepth - 1), true},
		"depth":                       {nested(maxDepth), false},
	} {
		r := etree.NewElement("r")
		r.CreateElement("x")
		tt.fill(r)
		if err := (&budget{}).spend(r, 1); (err == nil) != tt.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func nested(n int) func(*etree.Element) {
	return func(r *etree.Element) {
		for range n {
			r = r.CreateElement("x")
		}
	}
}

func TestNotAResponse(t *testing.T) {
	s, _ := setup(t, nil)
	for _, m := range []string{`<Response xmlns="urn:x"/>`, `<LogoutResponse xmlns="` + protocolNS + `"/>`} {
		if o := s.Read(base64.StdEncoding.EncodeToString([]byte(m)), "id", time.Now()); o.Refusal != "the message is not a SAML Response" {
			t.Errorf("%s: %q", m, o.Refusal)
		}
	}
}

func TestDecrypt(t *testing.T) {
	s, _ := setup(t, nil)
	_, stranger := fakeidp.Pair("stranger")
	seal := func(cert *x509.Certificate, content string) *etree.Element {
		e := xmlenc.OAEP()
		e.BlockCipher = xmlenc.AES128GCM
		data, err := e.Encrypt(cert, []byte(content), nil)
		if err != nil {
			t.Fatal(err)
		}
		el := etree.NewElement("EncryptedAssertion")
		el.AddChild(data)
		return el
	}
	mine := s.base.Certificate
	good := `<Assertion xmlns="` + assertionNS + `"/>`
	key := func(el *etree.Element) *etree.Element { return el.FindElement(".//EncryptedKey") }
	keys := func(el *etree.Element, others int) *etree.Element { // before the right one
		k := key(el)
		for range others {
			k.Parent().InsertChildAt(k.Index(), key(seal(stranger, good)).Copy())
		}
		return el
	}
	noKey := seal(mine, good)
	key(noKey).Parent().RemoveChild(key(noKey))
	noData := etree.NewElement("EncryptedAssertion")
	for name, tt := range map[string]struct {
		el   *etree.Element
		want string
	}{
		"for this SP":       {seal(mine, good), ""},
		"for several":       {keys(seal(mine, good), maxKeys-1), ""},
		"for too many":      {keys(seal(mine, good), maxKeys), "EncryptedKey elements"},
		"no key":            {noKey, "0 EncryptedKey elements"},
		"no data":           {noData, "no EncryptedData"},
		"for another SP":    {seal(stranger, good), "cannot be decrypted"},
		"another element":   {seal(mine, `<Advice xmlns="`+assertionNS+`"/>`), "cannot be decrypted"},
		"another namespace": {seal(mine, `<Assertion xmlns="urn:x"/>`), "cannot be decrypted"},
		"document type":     {seal(mine, `<!DOCTYPE a>`+good), "cannot be decrypted"},
		"not XML":           {seal(mine, `hello`), "cannot be decrypted"},
	} {
		a, err := s.decrypt(tt.el)
		if tt.want == "" && (err != nil || a.Tag != "Assertion") || tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// One confirmation that holds is enough, wherever it is.
func TestSeveralConfirmations(t *testing.T) {
	for name, change := range map[string]func(*etree.Element){
		"another method": func(e *etree.Element) { e.CreateAttr("Method", "urn:oasis:names:tc:SAML:2.0:cm:sender-vouches") },
		"no data":        func(e *etree.Element) { e.Child = nil },
	} {
		s, idp := setup(t, nil)
		idp.Edit = edit(".//SubjectConfirmation", func(e *etree.Element) {
			c := e.Copy()
			change(c)
			e.Parent().InsertChildAt(e.Index(), c)
		})
		if o := read(t, s, idp); strings.Contains(o.Refusal, "no bearer") {
			t.Errorf("%s: %q", name, o.Refusal)
		}
	}
}

func TestOnlySigningKeysCount(t *testing.T) {
	for use, want := range map[string]int{"signing": 1, "": 1, "encryption": 0} {
		_, idp := setup(t, nil)
		md, _ := samlsp.ParseMetadata(idp.Metadata())
		d := &md.IDPSSODescriptors[0]
		extra := d.KeyDescriptors[0]
		extra.Use = use
		d.KeyDescriptors = append([]saml.KeyDescriptor{extra}, d.KeyDescriptors...)
		s, err := New(Options{IdP: md})
		if err != nil || len(s.certs) != 1+want {
			t.Errorf("%q: %v", use, err)
		}
	}
}
