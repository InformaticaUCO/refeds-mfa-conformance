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

	// The cost of a signature grows with these, not only with the size.
	maxNodes      = 10000
	maxElements   = 5000
	maxDepth      = 50
	maxAttributes = 100 // of an element, namespace declarations included
	maxNamespaces = 500
)

var errUnsigned = errors.New("no signature")

// Read reads the SAMLResponse received for the request. Assertions, statements and times come only from the element that
// goxmldsig returned as verified. If the Response itself is not signed, its status cannot be, and Signed says so.
// ParseXMLResponse returns one assertion, hides the second-level status and refuses some of the faults the suite looks
// for, so this reads the message first and then asks the library too. docs/library-check.md has the details.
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
	statusCounts := o.Status != suite.StatusSuccess || len(assertions) == 0
	if statusCounts && !o.Signed && (first(root, assertionNS, "Issuer") == nil || root.SelectAttrValue("InResponseTo", "") == "") {
		return errors.New("it is not signed and does not name its issuer and the request it answers, so anyone could have sent it")
	}
	if !o.Signed && len(assertions) > 0 { // take the time from what is signed
		o.IssueInstant = time.Time{}
		if t := Instant(assertions[0].SelectAttrValue("IssueInstant", "")); t != nil {
			o.IssueInstant = *t
		}
	}
	// The validity is judged with the clock of the IdP, so that a wrong one can be reported instead of refused. It is safe
	// against replay: the response must answer a request that is still waiting.
	at := now
	if !o.IssueInstant.IsZero() {
		at = o.IssueInstant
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
			if st.Instant != nil && !strings.HasSuffix(st.AuthnInstant, "Z") {
				o.Notes = append(o.Notes, fmt.Sprintf("AuthnInstant %q is not in UTC with a final Z, as SAML asks; the profile does not mention it", st.AuthnInstant))
			}
		}
		readable = readable && len(sts) > 0
		o.Statements = append(o.Statements, sts...)
	}

	if statusCounts {
		if o.Signed {
			o.Notes = append(o.Notes, "the status comes from a signed message")
		} else {
			o.Notes = append(o.Notes, "the status comes from an unsigned message: nothing proves that the IdP sent it")
		}
	}
	if statusCounts || !readable {
		return nil // the library refuses these, but they are findings of the suite
	}
	if err := s.library(received, o.Signed, requestID, at); err != nil {
		return fmt.Errorf("the SAML library refuses it: %w", err)
	}
	return nil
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
	if err := (&budget{}).spend(doc.Root(), 1); err != nil {
		return nil, err
	}
	return doc.Root(), nil
}

type budget struct{ nodes, elements, namespaces int }

func (b *budget) spend(el *etree.Element, depth int) error {
	b.elements++
	b.nodes += len(el.Child)
	for _, a := range el.Attr {
		if a.Space == "xmlns" || a.Space == "" && a.Key == "xmlns" {
			b.namespaces++
		}
	}
	if len(el.Attr) > maxAttributes || depth > maxDepth || b.elements > maxElements || b.nodes > maxNodes || b.namespaces > maxNamespaces {
		return errors.New("the message is too complex: too many elements, levels, attributes or namespaces")
	}
	for _, c := range el.Child {
		if c, ok := c.(*etree.Element); ok {
			if err := b.spend(c, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

// atMostOne refuses what SAML does not allow to repeat: another reader could take the other one.
func atMostOne(el *etree.Element, ns string, tags ...string) error {
	for _, tag := range tags {
		if n := len(children(el, ns, tag)); n > 1 {
			return fmt.Errorf("it has %d %s elements", n, tag)
		}
	}
	return nil
}

// status returns the values of the top-level code and of the second, if there is one.
func status(r *etree.Element) (top, second string, err error) {
	sts := children(r, protocolNS, "Status")
	if len(sts) != 1 {
		return "", "", fmt.Errorf("the response has %d Status elements", len(sts))
	}
	codes := children(sts[0], protocolNS, "StatusCode")
	if len(codes) != 1 {
		return "", "", fmt.Errorf("the response has %d top-level StatusCode elements", len(codes))
	}
	if err := atMostOne(codes[0], protocolNS, "StatusCode"); err != nil {
		return "", "", fmt.Errorf("second-level status: %w", err)
	}
	codes = append(codes, children(codes[0], protocolNS, "StatusCode")...)
	for _, c := range codes {
		if c.SelectAttrValue("Value", "") == "" {
			return "", "", errors.New("the response has a StatusCode without Value")
		}
	}
	if len(codes) > 1 {
		second = codes[1].SelectAttrValue("Value", "")
	}
	return codes[0].SelectAttrValue("Value", ""), second, nil
}

func (s *SP) header(o *suite.Observation, r *etree.Element, requestID string) error {
	if v := r.SelectAttrValue("Version", ""); v != "2.0" {
		return fmt.Errorf("SAML version %q", v)
	}
	var err error
	if o.Status, o.SecondStatus, err = status(r); err != nil {
		return err
	}
	if err := atMostOne(r, assertionNS, "Issuer"); err != nil {
		return err
	}
	if t := Instant(r.SelectAttrValue("IssueInstant", "")); t != nil {
		o.IssueInstant = *t
	}
	// Absent values are only noted here: they are refused later in an unsigned status, and the library refuses them with an
	// assertion.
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
	if err := atMostOne(a, assertionNS, "Issuer", "Subject", "Conditions"); err != nil {
		return err
	}
	if i := first(a, assertionNS, "Issuer"); i == nil || i.Text() != s.base.IDPMetadata.EntityID {
		return errors.New("it was not issued by the IdP")
	}
	c := first(a, assertionNS, "Conditions")
	if c == nil {
		return errors.New("it has no Conditions")
	}
	if t := Instant(c.SelectAttrValue("NotBefore", "")); t != nil && at.Before(t.Add(-saml.MaxClockSkew)) {
		return errors.New("it is not valid yet")
	}
	if t := Instant(c.SelectAttrValue("NotOnOrAfter", "")); t != nil && !at.Before(t.Add(saml.MaxClockSkew)) {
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
		t := Instant(d.SelectAttrValue("NotOnOrAfter", ""))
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
		st.Instant = Instant(st.AuthnInstant)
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
	sp.SignatureVerifier = verifier{s} // the library compares certificates, not keys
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
	// Only the keys of the metadata count, whatever certificate or key the message names.
	sig := first(el, dsig.Namespace, "Signature")
	for _, info := range children(sig, dsig.Namespace, "KeyInfo") {
		sig.RemoveChild(info)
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

// verifier makes the library check the signatures with verify.
type verifier struct{ s *SP }

func (v verifier) VerifySignature(_ *dsig.ValidationContext, el *etree.Element) error {
	_, err := v.s.verify(el)
	return err
}

func (v verifier) VerifySignedElement(_ *dsig.ValidationContext, el *etree.Element) (*etree.Element, error) {
	return v.s.verify(el)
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

// Instant parses a time of SAML as the SP does. It is nil if absent or malformed.
func Instant(s string) *time.Time {
	var t saml.RelaxedTime
	if s == "" || t.UnmarshalText([]byte(s)) != nil {
		return nil
	}
	v := time.Time(t)
	return &v
}
