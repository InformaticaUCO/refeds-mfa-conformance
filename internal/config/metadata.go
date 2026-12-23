package config

import (
	"context"
	"crypto/tls"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/samlsp"
)

var fetchTimeout = 30 * time.Second

// ErrNoEntity means that the entity ID is not in the metadata, or is not that of an IdP.
var ErrNoEntity = errors.New("not an IdP of the metadata")

// SeveralError says that the metadata has several IdPs, so one has to be chosen.
type SeveralError struct{ IdPs []string }

func (e *SeveralError) Error() string {
	return fmt.Sprintf("the metadata has %d IdPs: choose one by its entity ID", len(e.IdPs))
}

// ParseMetadata returns the IdP with this entity ID, or the only one if it is empty. The errors never have content of the metadata.
func ParseMetadata(b []byte, entityID string) (*saml.EntityDescriptor, error) {
	var e *saml.EntityDescriptor
	var err error
	if entityID != "" {
		e, err = samlsp.ParseMetadataByEntityID(b, entityID)
	} else {
		e, err = samlsp.ParseMetadata(b)
	}
	if err == nil {
		if len(e.IDPSSODescriptors) == 0 {
			if entityID != "" {
				return nil, fmt.Errorf("%q: %w", entityID, ErrNoEntity)
			}
			return nil, errors.New("the metadata is not of an IdP")
		}
		return e, nil
	}
	ids, ok := idps(b)
	switch {
	case !ok:
		return nil, errors.New("this is not valid SAML metadata")
	case len(ids) == 0:
		return nil, errors.New("the metadata has no IdP")
	case entityID != "":
		return nil, fmt.Errorf("%q: %w", entityID, ErrNoEntity)
	case len(ids) > 1:
		return nil, &SeveralError{IdPs: ids}
	}
	return nil, errors.New("this is not valid SAML metadata")
}

// idps lists the IdPs of valid metadata.
func idps(b []byte) (ids []string, ok bool) {
	add := func(e *saml.EntityDescriptor) {
		if len(e.IDPSSODescriptors) > 0 && !slices.Contains(ids, e.EntityID) {
			ids = append(ids, e.EntityID)
		}
	}
	if e, err := samlsp.ParseMetadata(b); err == nil {
		add(e)
		return ids, true
	}
	var root saml.EntitiesDescriptor
	if err := xml.Unmarshal(b, &root); err != nil {
		return nil, false
	}
	var walk func(*saml.EntitiesDescriptor)
	walk = func(es *saml.EntitiesDescriptor) {
		for i := range es.EntityDescriptors {
			add(&es.EntityDescriptors[i])
		}
		for i := range es.EntitiesDescriptors {
			walk(&es.EntitiesDescriptors[i])
		}
	}
	walk(&root)
	return ids, true
}

func readAll(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, MaxMetadata+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxMetadata {
		return nil, fmt.Errorf("larger than %d MiB", MaxMetadata>>20)
	}
	return b, nil
}

// refusal is an error of ours, which can be shown as it is.
type refusal string

func (r refusal) Error() string { return string(r) }

// secure says if the keys to trust can come from there: it has to be https, or this same machine.
func secure(u *url.URL) error {
	if ip := net.ParseIP(u.Hostname()); u.Scheme == "https" || u.Scheme == "http" && (u.Hostname() == "localhost" || ip != nil && ip.IsLoopback()) {
		return nil
	}
	return refusal(u.Redacted() + " is not https")
}

// Fetch reads metadata from an address. The errors never have content of the response.
func Fetch(ctx context.Context, address string) ([]byte, error) {
	u, err := url.Parse(address)
	if err != nil || !isURL(address) || u.Hostname() == "" {
		return nil, errors.New("not an https address")
	}
	if err := secure(u); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, errors.New("not an https address")
	}
	client := http.Client{Timeout: fetchTimeout, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) > 5 {
			return refusal("too many redirects")
		}
		return secure(r.URL)
	}}
	resp, err := client.Do(req)
	if err != nil {
		return nil, explain(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the server answered %d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
	}
	b, err := readAll(resp.Body)
	if t, ok := errors.AsType[net.Error](err); ok {
		return nil, explain(t)
	}
	return b, err
}

// explain why there is no response. Some errors of net/http quote what the server sent, so only the known ones are shown.
func explain(err error) error {
	if r, ok := errors.AsType[refusal](err); ok {
		return r
	}
	if t, ok := errors.AsType[net.Error](err); ok && t.Timeout() {
		return errors.New("the server did not answer in time")
	}
	if e, ok := errors.AsType[*net.DNSError](err); ok {
		return fmt.Errorf("the name %s could not be found", e.Name)
	}
	if e, ok := errors.AsType[*tls.CertificateVerificationError](err); ok {
		return fmt.Errorf("the certificate of the server is not valid: %w", e.Err)
	}
	if e, ok := errors.AsType[*net.OpError](err); ok && e.Op == "dial" {
		return fmt.Errorf("could not connect to the server: %w", e.Err)
	}
	return errors.New("the server gave no valid HTTP response")
}
