package sp

import (
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/beevik/etree"
	"github.com/crewjam/saml"
	"github.com/crewjam/saml/xmlenc"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/russellhaering/goxmldsig/etreeutils"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/suite"
)

const (
	protocolNS  = "urn:oasis:names:tc:SAML:2.0:protocol"
	assertionNS = "urn:oasis:names:tc:SAML:2.0:assertion"
	xmlencNS    = "http://www.w3.org/2001/04/xmlenc#"
	bearer      = "urn:oasis:names:tc:SAML:2.0:cm:bearer" //nolint:gosec // not a credential

	maxAssertions = 10
	maxKeys       = 5
	// The library refuses messages over 90 s old. Beyond this difference they are read with the clock of the IdP.
	maxGap = time.Minute
)

var errUnsigned = errors.New("no signature")

// Read reads the SAMLResponse received for the request. Assertions, statements and times come only from the element that
// goxmldsig returned as verified. If the Response itself is not signed, its status cannot be, and Signed says so. ParseXMLResponse returns one assertion, hides the second-level status
// and refuses some of the faults the suite looks for, so this reads the message first and then asks the library too.
// docs/library-check.md has the details.
func (s *SP) Read(encoded, requestID string, now time.Time) *suite.Observation {
	o := &suite.Observation{Statements: []suite.Statement{}}
	if err := s.read(o, encoded, requestID, now); err != nil {
		o.Refusal = err.Error()
	}
	return o
}

func (s *SP) read(o *suite.Observation, encoded, requestID string, now time.Time) error {
	raw, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(encoded), ""))
	if err != nil {
		return fmt.Errorf("the response is not Base64: %w", err)
	}
	o.Raw = strings.ToValidUTF8(string(raw), "\uFFFD")
	received, err := parse(raw)
	if err != nil {
		return err
	}
	if received.Tag != "Response" || received.NamespaceURI() != protocolNS {
		return errors.New("the message is not a SAML Response")
	}

	root := received
	switch signed, err := s.verify(received); {
	case err == nil:
		root, o.Signed = signed, true
	case !errors.Is(err, errUnsigned):
		return fmt.Errorf("signature of the Response: %w", err)
	}

	if err := s.header(o, root, requestID); err != nil {
		return err
	}
	assertions, err := s.assertions(received, root, o.Signed)
	if err != nil {
		return err
	}
	o.Assertions = len(assertions)
	if !o.Signed && len(assertions) > 0 { // take the time from what is signed
		o.IssueInstant = time.Time{}
		if t := instant(assertions[0].SelectAttrValue("IssueInstant", "")); t != nil {
			o.IssueInstant = *t
		}
	}
	at := now
	if gap := o.IssueInstant.Sub(now); gap.Abs() > maxGap && !o.IssueInstant.IsZero() {
		at = o.IssueInstant // safe against replay: the response must answer a request that is still waiting
	}
	readable := true
	for _, a := range assertions {
		if err := s.conditions(a, requestID, at); err != nil {
			return fmt.Errorf("assertion %q: %w", a.SelectAttrValue("ID", ""), err)
		}
		sts := statements(a)
		if len(sts) == 0 {
			o.Notes = append(o.Notes, "an assertion has no AuthnStatement")
		}
		for _, st := range sts {
			readable = readable && (st.AuthnInstant == "" || st.Instant != nil)
		}
		readable = readable && len(sts) > 0
		o.Statements = append(o.Statements, sts...)
	}

	if o.Status != suite.StatusSuccess {
		if o.Signed {
			o.Notes = append(o.Notes, "the error status comes from a signed message")
		} else {
			o.Notes = append(o.Notes, "the error status comes from an unsigned message: nothing proves that the IdP sent it")
		}
		return nil
	}
	if len(assertions) == 0 || !readable {
		return nil // the library refuses these, but they are findings of the suite
	}
	return s.library(received, o.Signed, requestID, at)
}

func parse(raw []byte) (*etree.Element, error) {
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(raw); err != nil {
		return nil, fmt.Errorf("malformed XML: %w", err)
	}
	for _, t := range doc.Child {
		if _, ok := t.(*etree.Directive); ok {
			return nil, errors.New("the message has a document type declaration")
		}
	}
	if doc.Root() == nil {
		return nil, errors.New("malformed XML: no root element")
	}
	return doc.Root(), nil
}

func (s *SP) header(o *suite.Observation, r *etree.Element, requestID string) error {
	if v := r.SelectAttrValue("Version", ""); v != "2.0" {
		return fmt.Errorf("SAML version %q", v)
	}
	codes := children(first(r, protocolNS, "Status"), protocolNS, "StatusCode")
	if len(codes) != 1 {
		return errors.New("the response has no single top-level StatusCode")
	}
	o.Status = codes[0].SelectAttrValue("Value", "")
	if c := first(codes[0], protocolNS, "StatusCode"); c != nil {
		o.SecondStatus = c.SelectAttrValue("Value", "")
	}
	if t := instant(r.SelectAttrValue("IssueInstant", "")); t != nil {
		o.IssueInstant = *t
	}
	// Absent values are only noted here: the library refuses them in a response with status Success.
	switch v := r.SelectAttrValue("Destination", ""); v {
	case s.base.AcsURL.String():
	case "":
		o.Notes = append(o.Notes, "the response has no Destination")
	default:
		return fmt.Errorf("the Destination of the response is %q", v)
	}
	switch v := r.SelectAttrValue("InResponseTo", ""); v {
	case requestID:
	case "":
		o.Notes = append(o.Notes, "the response has no InResponseTo; paired with its request by RelayState")
	default:
		return fmt.Errorf("the response answers another request: InResponseTo %q", v)
	}
	if i := first(r, assertionNS, "Issuer"); i != nil && i.Text() != s.base.IDPMetadata.EntityID {
		return fmt.Errorf("the response was issued by %q", i.Text())
	}
	return nil
}

// assertions returns those of the response, decrypted, each covered by a valid signature.
func (s *SP) assertions(received, root *etree.Element, responseSigned bool) ([]*etree.Element, error) {
	got, covered := assertionElements(received), assertionElements(root)
	if len(got) != len(covered) {
		return nil, errors.New("the signature does not cover all the assertions")
	}
	if len(got) > maxAssertions {
		return nil, fmt.Errorf("more than %d assertions", maxAssertions)
	}
	var out []*etree.Element
	for i := range got {
		el, content := got[i], covered[i]
		if el.Tag == "EncryptedAssertion" {
			plain, err := s.decrypt(content)
			if err != nil {
				return nil, fmt.Errorf("encrypted assertion: %w", err)
			}
			el, content = plain, plain
		}
		// A signature on the assertion must be valid even if that of the response already covers it.
		switch signed, err := s.verify(el); {
		case err == nil:
			content = signed
		case errors.Is(err, errUnsigned) && responseSigned:
		case errors.Is(err, errUnsigned):
			return nil, errors.New("neither the response nor the assertion is signed")
		default:
			return nil, fmt.Errorf("signature of the assertion: %w", err)
		}
		out = append(out, content)
	}
	return out, nil
}

func assertionElements(r *etree.Element) []*etree.Element {
	return slices.DeleteFunc(r.ChildElements(), func(c *etree.Element) bool {
		return c.NamespaceURI() != assertionNS || c.Tag != "Assertion" && c.Tag != "EncryptedAssertion"
	})
}

func (s *SP) decrypt(el *etree.Element) (*etree.Element, error) {
	data := first(el, xmlencNS, "EncryptedData")
	if data == nil {
		return nil, errors.New("no EncryptedData")
	}
	data = data.Copy()
	keys := children(el, xmlencNS, "EncryptedKey")
	for _, k := range data.FindElements("./KeyInfo/EncryptedKey") {
		keys = append(keys, k)
		k.Parent().RemoveChild(k)
	}
	if len(keys) == 0 || len(keys) > maxKeys {
		return nil, fmt.Errorf("%d EncryptedKey elements", len(keys))
	}
	for _, k := range keys {
		cek, err := xmlenc.Decrypt(s.key, k)
		if err != nil {
			continue
		}
		plain, err := xmlenc.Decrypt(cek, data)
		if err != nil {
			continue
		}
		a, err := parse(plain)
		if err != nil || a.Tag != "Assertion" || a.NamespaceURI() != assertionNS {
			break
		}
		return a, nil
	}
	return nil, errors.New("cannot be decrypted with the key of the SP")
}

// conditions checks that the assertion is for this SP, this request and this moment. The library drops, without an
// error, an assertion that fails if another one passes.
func (s *SP) conditions(a *etree.Element, requestID string, at time.Time) error {
	if i := first(a, assertionNS, "Issuer"); i == nil || i.Text() != s.base.IDPMetadata.EntityID {
		return errors.New("it was not issued by the IdP")
	}
	c := first(a, assertionNS, "Conditions")
	if c == nil {
		return errors.New("it has no Conditions")
	}
	if t := instant(c.SelectAttrValue("NotBefore", "")); t != nil && at.Before(t.Add(-saml.MaxClockSkew)) {
		return errors.New("it is not valid yet")
	}
	if t := instant(c.SelectAttrValue("NotOnOrAfter", "")); t != nil && !at.Before(t.Add(saml.MaxClockSkew)) {
		return errors.New("it has expired")
	}
	restrictions := children(c, assertionNS, "AudienceRestriction")
	if len(restrictions) == 0 {
		return errors.New("it has no AudienceRestriction")
	}
	for _, r := range restrictions {
		if !slices.ContainsFunc(children(r, assertionNS, "Audience"), func(e *etree.Element) bool { return e.Text() == s.base.EntityID }) {
			return errors.New("its audience is not this SP")
		}
	}
	for _, sc := range children(first(a, assertionNS, "Subject"), assertionNS, "SubjectConfirmation") {
		d := first(sc, assertionNS, "SubjectConfirmationData")
		if d == nil || sc.SelectAttrValue("Method", "") != bearer {
			continue
		}
		t := instant(d.SelectAttrValue("NotOnOrAfter", ""))
		if d.SelectAttrValue("Recipient", "") == s.base.AcsURL.String() && d.SelectAttrValue("InResponseTo", "") == requestID &&
			t != nil && at.Before(t.Add(saml.MaxClockSkew)) {
			return nil
		}
	}
	return errors.New("no bearer SubjectConfirmation for this SP and this request")
}

func statements(a *etree.Element) (out []suite.Statement) {
	for _, el := range children(a, assertionNS, "AuthnStatement") {
		st := suite.Statement{
			Assertion: a.SelectAttrValue("ID", ""), ClassRefs: []string{},
			AuthnInstant: el.SelectAttrValue("AuthnInstant", ""),
		}
		st.Instant = instant(st.AuthnInstant)
		for _, c := range children(el, assertionNS, "AuthnContext") {
			for _, r := range children(c, assertionNS, "AuthnContextClassRef") {
				st.ClassRefs = append(st.ClassRefs, r.Text())
			}
		}
		out = append(out, st)
	}
	return out
}

// library asks for the opinion of the library, which checks more than this package. It refuses an unsigned Response with
// several assertions, so it gets them one by one.
func (s *SP) library(received *etree.Element, signed bool, requestID string, at time.Time) error {
	sp := s.base
	sp.Clock = dsig.NewFakeClockAt(at)
	n := len(assertionElements(received))
	if signed {
		n = 1
	}
	for i := range n {
		msg := received.Copy()
		if !signed {
			for k, a := range assertionElements(msg) {
				if k != i {
					msg.RemoveChild(a)
				}
			}
		}
		doc := etree.NewDocument()
		doc.SetRoot(msg)
		b, err := doc.WriteToBytes()
		if err != nil {
			return err
		}
		if _, err := sp.ParseXMLResponse(b, []string{requestID}, sp.AcsURL); err != nil {
			var invalid *saml.InvalidResponseError
			if errors.As(err, &invalid) {
				err = invalid.PrivateErr
			}
			return err
		}
	}
	return nil
}

// verify returns what the signature of el covers, or errUnsigned. It is what the library does internally, for the
// messages the library refuses before looking at the signature.
func (s *SP) verify(el *etree.Element) (*etree.Element, error) {
	sigs := children(el, dsig.Namespace, "Signature")
	if len(sigs) == 0 {
		return nil, errUnsigned
	}
	refs := children(first(sigs[0], dsig.Namespace, "SignedInfo"), dsig.Namespace, "Reference")
	id := el.SelectAttrValue("ID", "")
	if len(sigs) != 1 || len(refs) != 1 || id == "" || refs[0].SelectAttrValue("URI", "") != "#"+id {
		return nil, errors.New("it does not reference exactly the element it is in")
	}
	ns, err := namespaces(el)
	if err != nil {
		return nil, err
	}
	if el, err = etreeutils.NSDetatch(ns, el); err != nil {
		return nil, err
	}
	if info := el.FindElement("./Signature/KeyInfo"); info != nil && info.FindElement("./X509Data/X509Certificate") == nil {
		info.Parent().RemoveChild(info) // a bare key; only those of the metadata count
	}
	for _, cert := range s.certs {
		v := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{Roots: []*x509.Certificate{cert}})
		v.IdAttribute = "ID"
		var signed *etree.Element
		if signed, err = v.Validate(el.Copy()); err == nil {
			return signed, nil
		}
	}
	return nil, err
}

func namespaces(el *etree.Element) (etreeutils.NSContext, error) {
	ctx := etreeutils.EmptyNSContext
	if p := el.Parent(); p != nil {
		var err error
		if ctx, err = namespaces(p); err != nil {
			return ctx, err
		}
	}
	return ctx.SubContext(el)
}

func children(el *etree.Element, ns, tag string) []*etree.Element {
	if el == nil {
		return nil
	}
	return slices.DeleteFunc(el.ChildElements(), func(c *etree.Element) bool { return c.Tag != tag || c.NamespaceURI() != ns })
}

func first(el *etree.Element, ns, tag string) *etree.Element {
	if c := children(el, ns, tag); len(c) > 0 {
		return c[0]
	}
	return nil
}

func instant(s string) *time.Time {
	var t saml.RelaxedTime
	if s == "" || t.UnmarshalText([]byte(s)) != nil {
		return nil
	}
	v := time.Time(t)
	return &v
}
