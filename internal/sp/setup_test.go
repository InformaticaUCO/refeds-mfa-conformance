package sp

import (
	"reflect"
	"strings"
	"testing"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/samlsp"

	"github.com/InformaticaUCO/refeds-mfa-conformance/internal/fakeidp"
)

// Before the operator chooses an IdP, the SP can only be registered.
func TestWithoutIdP(t *testing.T) {
	s, _ := setup(t, func(o *Options) { o.IdP = nil })
	if b, err := s.Metadata(); err != nil || !strings.Contains(string(b), acs) {
		t.Errorf("%v %s", err, b)
	}
	if s.IdP() != "" || s.ErrorURL() != "" || s.IdPMetadata() != nil {
		t.Errorf("%q %q", s.IdP(), s.ErrorURL())
	}
}

func TestWithAnotherIdP(t *testing.T) {
	s, idp := setup(t, func(o *Options) { o.IdP = nil })
	md, err := samlsp.ParseMetadata(idp.Metadata())
	if err != nil {
		t.Fatal(err)
	}
	with, err := s.With(md, true)
	if err != nil {
		t.Fatal(err)
	}
	if s.IdP() != "" || with.IdP() != fakeidp.EntityID || !with.SignRequests() || with.EntityID() != entity || with.ACS() != acs {
		t.Errorf("%+v", with.options)
	}
	if o := read(t, with, idp); o.Refusal != "" {
		t.Error(o.Refusal)
	}
	if _, err := s.With(&saml.EntityDescriptor{EntityID: "x"}, false); err == nil || !strings.Contains(err.Error(), "not of an IdP") {
		t.Errorf("%v", err)
	}
}

// The metadata that a report keeps gives the same SP.
func TestIdPMetadataRoundTrip(t *testing.T) {
	yes := true
	s, _ := setup(t, func(o *Options) { o.IdP.IDPSSODescriptors[0].WantAuthnRequestsSigned = &yes })
	md, err := samlsp.ParseMetadata(s.IdPMetadata())
	if err != nil {
		t.Fatal(err)
	}
	again, err := s.With(md, false)
	if err != nil {
		t.Fatal(err)
	}
	if !again.sign || again.ErrorURL() != s.ErrorURL() || !reflect.DeepEqual(again.certs, s.certs) || string(again.IdPMetadata()) != string(s.IdPMetadata()) {
		t.Errorf("%s\n%s", again.IdPMetadata(), s.IdPMetadata())
	}
	l1, b1 := s.endpoint()
	if l2, b2 := again.endpoint(); l1 != l2 || b1 != b2 {
		t.Errorf("%s %s", l2, b2)
	}
}
