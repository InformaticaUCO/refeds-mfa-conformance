# Library check: github.com/crewjam/saml v0.6.3

Can the suite send the requests it needs and see everything the IdP answers, with signature verification on?
**Yes, with the core package `saml` and the points under [How to use it](#how-to-use-it).** Checked against the source of
v0.6.3 and with a throwaway program that signed and encrypted its own responses.

## Requests

`ServiceProvider.MakeAuthenticationRequest` builds all the variants, with `RequestedAuthnContext` and `ForceAuthn` set
on the `ServiceProvider`:

| Variant | Result |
|---|---|
| One or two `AuthnContextClassRef` (`AuthnContextClassRefs`) | Written in order, with `Comparison="exact"` |
| With `ForceAuthn` | `ForceAuthn="true"`; attribute absent when the field is `nil` |
| No context | `<RequestedAuthnContext>` absent |

The library always adds a `<NameIDPolicy>`, which could cause errors unrelated to the profile. Setting
`req.NameIDPolicy = nil` before `Redirect` or `Post` removes it. For HTTP-POST with signed requests, call
`SignAuthnRequest` after that change.

## Responses

**The known risk does not affect v0.6.3.** The README that mentions `x/samlsp` is that of the main branch; the tag
does not contain the package. In v0.6.3 the check is `ServiceProvider.ValidateAuthnContextClassRef`, off by default: a
response with another class is accepted and returned. Do not move to `x/samlsp` when upgrading.

`ParseXMLResponse` does hide other things:

| What the IdP sends | What the library does | How the suite sees it |
|---|---|---|
| Several assertions, Response signed | Returns only the first | Verified element |
| Several assertions, Response unsigned | Refuses it before checking any signature | Parse one copy of the Response per assertion; each keeps all the checks |
| One valid assertion and one invalid | Drops the invalid one without an error | Verified element; count the assertions |
| Error status | `ErrBadStatus` with the top-level code only | Second-level code from the message |
| Error status and an assertion | Same; the assertion is not mentioned | Verified element |
| Error without `Destination` (if signed) or `InResponseTo` | Refuses it before reading the status | Status from the message; pair it with the request by RelayState |
| No `AuthnInstant` | Accepts it, as the year 1 | Verified element: attribute absent |
| Malformed `AuthnInstant` | Refuses the response | Verified element |
| Two `AuthnContextClassRef` in one context (invalid) | Keeps the last | Verified element |
| `AuthnContextDecl`, `AuthnContextDeclRef` | Not parsed | Verified element |
| `Success` and no assertion, or an assertion without `<AuthnStatement>` | Refuses it | Verified element |

If only the assertion is signed, two of these cases (an error status with an assertion, a malformed `AuthnInstant`) are
refused before the library reaches the signature. The suite then verifies the assertion itself with `goxmldsig`, which
the library already uses.

It keeps white space around the class, and does not judge `AuthnInstant`, so a time in the future gets through.

## How to use it

The suite ended up verifying the signatures itself with `goxmldsig`, in one path for all the cases, and then passing the
response through the library as a second check. The hook described here only makes the library use that same path.

- **Verified element.** Set `ServiceProvider.SignatureVerifier` to a type that implements `SignedElementVerifier`: it
  calls `Validate` and keeps the element returned, which is what the signature covers. Read the statements from there,
  never from the raw message. Discard it if the final error matches `ErrInvalidSignature`, because the library checks the
  signature reference after the hook.
- **Several signing certificates.** With the hook set, the library no longer tries each certificate when the signature has
  no `<KeyInfo>`, and fails with “Missing x509 Element”. The hook has to try them one by one.
- **Encrypted assertions.** If only the Response is signed, the verified element holds the ciphertext. Decrypt it with
  the public function `xmlenc.Decrypt`. The key of the SP must be RSA.
- **Status of an error.** `InvalidResponseError.Response` keeps the whole message. The library accepts unsigned errors and
  so must the suite, because many IdPs do not sign them. But anyone can post such a message, so the suite asks it to name
  the IdP as `Issuer` and the request in `InResponseTo`, and marks the verdicts that rest on it. The same goes for an
  unsigned `Success` without an assertion. With a signed assertion, SAML lets the Response leave the `Issuer` out.
- **Renewed certificates.** The library compares the certificate in the message with those of the metadata, byte by byte. In
  metadata a certificate only carries a key, so the suite ignores the one in the message and tries the keys of the metadata.
- **Repeated elements.** With two `<Status>`, `<Subject>` or `<Conditions>`, the library takes one of them. The suite
  refuses the message.
- **Refusals for other reasons** (audience, recipient, expiry, issuer) stay on. They are SAML faults, not findings about
  the profile: the suite shows the reason and does not judge the exchange.
- **Clocks.** The library refuses a message whose `IssueInstant` is more than 90 s old (`MaxIssueDelay`) or more than
  180 s in the future (`MaxClockSkew`). Both are package variables. An IdP whose clock is over 90 s slow is refused
  before `AuthnInstant` can be read. The suite gives the library the `IssueInstant` as the time, and reports the difference
  with its own clock.
- **Bindings.** Set `AssertionConsumerServiceBindings` to HTTP-POST only; by default the metadata also offers
  HTTP-Artifact.
- **Metadata.** `errorURL` is parsed, as `ErrorURL` of the `IDPSSODescriptor`.
