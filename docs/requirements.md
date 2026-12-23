# Requirements of the REFEDS MFA Profile v2.0

The obligations in sections 3 and 4 of the profile, and the declarative sentences that define or complete them,
taken only from the copy in
[`spec/REFEDS-mfa-profile-2.0.md`](../spec/REFEDS-mfa-profile-2.0.md). Sections 1 and 2 and the appendices are
informative and create no requirement. The decisions under [Ambiguities](#ambiguities) also draw on the
REFEDS practitioner’s guide, which is informative and not in this repository. Quotes are © REFEDS,
[CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/).

- [How to read an entry](#how-to-read-an-entry)
- [Summary](#summary)
- [Section 3: definitions](#section-3-definitions)
- [Section 4: signalling](#section-4-signalling)
- [Text without an entry](#text-without-an-entry)
- [Ambiguities](#ambiguities)
- [Keyword check](#keyword-check)

## How to read an entry

- **Identifier**: section plus a letter. A clause with several obligations has several entries.
- **Level**: the RFC 2119 keyword, or *Declarative* for a normative sentence without one. A decision can change it; the entry says so.
- **Effective level**: only in declarative entries. The entry or decision that governs it, and so whether a failure is a breach or a deviation.
- **Binds**: IdP, SP, both or deployer. “IdP” includes the OP and “SP” the RP, as in the profile.
- **Quote**: literal; “[…]” marks omitted text.
- **Observable**: whether an SP can see it in the SAML exchange (for R-4.3-g, in the metadata), once the precondition holds. In a response, the suite looks at every `<AuthnStatement>` of every assertion.
  - *Yes*: a message shows whether it is met.
  - *Partly*: a message shows something, but not enough to decide in every case.
  - *No*: compliance and breach look the same to the SP.
- **Applies to**: only in entries that depend on what the IdP offers.
- **Precondition**: what must have happened before. An SP cannot check how the user authenticated, so it has to come from elsewhere. Requests use `Comparison` set to `exact`.
- **Scope**: *In*; *Manual check* (binds the IdP or its deployer, not observable); or *Out*, with the reason. It follows the scope in the README.

## Summary

Levels after the decisions under [Ambiguities](#ambiguities). [Keyword check](#keyword-check) counts the keywords of the text.

| Level | Entries | In | Manual check | Out |
|---|---|---|---|---|
| MUST | 24 | 12 | 5 | 7 |
| MUST NOT | 2 | 1 | 1 | 0 |
| SHOULD | 15 | 6 | 4 | 5 |
| SHOULD NOT | 1 | 1 | 0 | 0 |
| MAY | 2 | 1 | 1 | 0 |
| Declarative | 15 | 8 | 4 | 3 |
| **Total** | 59 | 29 | 15 | 15 |

| Observable | Entries | In | Manual check | Out |
|---|---|---|---|---|
| Yes | 14 | 10 | 0 | 4 |
| Partly | 20 | 19 | 0 | 1 |
| No | 25 | 0 | 15 | 10 |

## Section 3: definitions

### §3.1 Multiple Factors

#### R-3.1-a

> The authentication of the user’s current session MUST use a combination of at least two of the four distinct types of factors: Something the user has […] Something the user knows […] Something the user is […] Something the user does […]

- **Section**: 3.1
- **Level**: MUST
- **Binds**: IdP
- **Observable**: No. The assertion carries an identifier for the strength, not the factors used.
- **Precondition**: None: not observable.
- **Scope**: Manual check
- **Applies to**: IdPs that offer MFA, General or Phishing-Resistant; *not applicable* to the rest (decision on [A-19](#a-19))
- **Ambiguities**: [A-27](#a-27), [A-29](#a-29)

### §3.2 Factor Independence

#### R-3.2-a

> Initial enrolment of one or more additional factors MAY take place subject to authentication by only a single factor.

- **Section**: 3.2
- **Level**: MAY
- **Binds**: IdP
- **Observable**: No. Enrolment happens inside the IdP.
- **Precondition**: None: not observable.
- **Scope**: Manual check: record only. It cannot fail
- **Applies to**: IdPs that offer MFA, General or Phishing-Resistant; *not applicable* to the rest (decision on [A-19](#a-19))
- **Ambiguities**: [A-17](#a-17)

#### R-3.2-b

> Subsequently, the factors used MUST be independent […]

- **Section**: 3.2
- **Level**: MUST
- **Binds**: IdP
- **Observable**: No. The assertion does not describe the factors.
- **Precondition**: None: not observable.
- **Scope**: Manual check
- **Applies to**: IdPs that offer MFA, General or Phishing-Resistant; *not applicable* to the rest (decision on [A-19](#a-19))

#### R-3.2-c

> […] the factors used MUST be independent; this includes processes to recover, replace, or add authentication factors.

- **Section**: 3.2
- **Level**: MUST
- **Binds**: IdP
- **Observable**: No. These processes take place outside the SAML exchange.
- **Precondition**: None: not observable.
- **Scope**: Manual check
- **Applies to**: IdPs that offer MFA, General or Phishing-Resistant; *not applicable* to the rest (decision on [A-19](#a-19))
- **Ambiguities**: [A-17](#a-17)

#### R-3.2-d

> The combination of the factors MUST mitigate risks related to compromise of any (single) factor.

- **Section**: 3.2
- **Level**: MUST
- **Binds**: IdP
- **Observable**: No. It is a property of the factors the IdP accepts.
- **Precondition**: None: not observable.
- **Scope**: Manual check
- **Applies to**: IdPs that offer MFA, General or Phishing-Resistant; *not applicable* to the rest (decision on [A-19](#a-19))
- **Ambiguities**: [A-17](#a-17)

### §3.4 General MFA

#### R-3.4-a

> If the requirements of Sections 3.1, 3.2, and 3.3 are met, the authentication event qualifies as **General MFA**.

- **Section**: 3.4
- **Level**: Declarative
- **Binds**: IdP
- **Observable**: No. The SP sees the claim (R-4.1-a), not whether the event qualifies.
- **Precondition**: None: not observable.
- **Scope**: Manual check
- **Effective level**: definition. Its conditions are MUST: R-3.1-a, R-3.2-b to R-3.2-d and R-4.2.4.1-a (A-16).
- **Applies to**: IdPs that offer MFA, General or Phishing-Resistant; *not applicable* to the rest (decision on [A-19](#a-19))
- **Ambiguities**: [A-16](#a-16)

### §3.5 Phishing-Resistant MFA

#### R-3.5-a

> A phishing-resistant authentication factor: MUST ensure that only the legitimate user, interacting directly with their intended Trusted Verifier, can complete authentication, even if an attacker attempts to redirect the user to a spoofed verifier.

- **Section**: 3.5
- **Level**: MUST
- **Binds**: IdP
- **Observable**: No. It is a property of the factor.
- **Precondition**: None: not observable.
- **Scope**: Manual check
- **Applies to**: IdPs that offer Phishing-Resistant MFA; *not applicable* to the rest (decision on [A-19](#a-19))

#### R-3.5-b

> A phishing-resistant authentication factor: […] MUST NOT rely on shared secrets or valid authenticator outputs (e.g., passwords, one-time codes, or challenges) sent during the authentication process that a remote attacker could capture, replay, or instruct the user to reveal.

- **Section**: 3.5
- **Level**: MUST NOT
- **Binds**: IdP
- **Observable**: No. It is a property of the factor.
- **Precondition**: None: not observable.
- **Scope**: Manual check
- **Applies to**: IdPs that offer Phishing-Resistant MFA; *not applicable* to the rest (decision on [A-19](#a-19))

#### R-3.5-c

> If the requirements of Sections 3.1, 3.2, and 3.3 are met and at least one factor from Section 3.1 is a phishing-resistant authentication factor, the authentication event qualifies as **Phishing-Resistant MFA**.

- **Section**: 3.5
- **Level**: Declarative
- **Binds**: IdP
- **Observable**: No. The SP sees the claim (R-4.1-c), not whether the event qualifies.
- **Precondition**: None: not observable.
- **Scope**: Manual check
- **Effective level**: definition. Its conditions are MUST or MUST NOT: those of R-3.4-a, plus R-3.5-a and R-3.5-b.
- **Applies to**: IdPs that offer Phishing-Resistant MFA; *not applicable* to the rest (decision on [A-19](#a-19))
- **Ambiguities**: [A-16](#a-16), [A-29](#a-29)

## Section 4: signalling

### §4.1 Profile Identifiers

#### R-4.1-a

> […] the following identifiers are used. To signal General MFA: Identifier: https://refeds.org/profile/mfa

- **Section**: 4.1
- **Level**: Declarative
- **Binds**: Both
- **Observable**: Partly. In the `<saml:AuthnContextClassRef>` of the assertion, as the exact identifier; in the request, in the same element of `<RequestedAuthnContext>`. The SP can only catch a value that is almost the identifier (white space, case, a trailing slash): any other value may mean that the IdP is not signalling the strength (A-12).
- **Precondition**: The IdP signals General MFA in an assertion. When it has to is set by §4.2.2.
- **Scope**: In
- **Effective level**: MUST, by R-4.3-c in assertions and by R-4.3-b in requests: a failure is a breach.
- **Applies to**: IdPs that offer MFA, General or Phishing-Resistant; *not applicable* to the rest (decision on [A-19](#a-19))
- **Ambiguities**: [A-12](#a-12), [A-20](#a-20)

#### R-4.1-b

> This identifier represents authentication performed in accordance with Section 3.4.

- **Section**: 4.1
- **Level**: Declarative (binding; decision on [A-18](#a-18))
- **Binds**: IdP
- **Observable**: No. The identifier is visible, but a true and a false claim look the same.
- **Precondition**: None: not observable.
- **Scope**: Manual check
- **Effective level**: binding, by A-18: a failure is a breach.
- **Applies to**: IdPs that offer MFA, General or Phishing-Resistant; *not applicable* to the rest (decision on [A-19](#a-19))
- **Ambiguities**: [A-18](#a-18)

#### R-4.1-c

> […] the following identifiers are used. […] To signal Phishing-Resistant MFA: Identifier: https://refeds.org/profile/mfa/phr

- **Section**: 4.1
- **Level**: Declarative
- **Binds**: Both
- **Observable**: Partly. In the `<saml:AuthnContextClassRef>` of the assertion, as the exact identifier; in the request, in the same element of `<RequestedAuthnContext>`. The SP can only catch a value that is almost the identifier (white space, case, a trailing slash): any other value may mean that the IdP is not signalling the strength (A-12).
- **Precondition**: The IdP signals Phishing-Resistant MFA in an assertion. When it has to is set by §4.2.2.
- **Scope**: In
- **Effective level**: MUST, by R-4.3-c in assertions and by R-4.3-b in requests: a failure is a breach.
- **Applies to**: IdPs that offer Phishing-Resistant MFA; *not applicable* to the rest (decision on [A-19](#a-19))
- **Ambiguities**: [A-12](#a-12), [A-20](#a-20)

#### R-4.1-d

> This identifier represents authentication performed in accordance with Section 3.5.

- **Section**: 4.1
- **Level**: Declarative (binding; decision on [A-18](#a-18))
- **Binds**: IdP
- **Observable**: No. The identifier is visible, but a true and a false claim look the same.
- **Precondition**: None: not observable.
- **Scope**: Manual check
- **Effective level**: binding, by A-18: a failure is a breach.
- **Applies to**: IdPs that offer Phishing-Resistant MFA; *not applicable* to the rest (decision on [A-19](#a-19))
- **Ambiguities**: [A-18](#a-18), [A-29](#a-29)

### §4.2.1 SP/RP Request Requirements

#### R-4.2.1-a

> An SP/RP conforming to this Profile SHOULD explicitly request exactly one of General MFA or Phishing-Resistant MFA […]

- **Section**: 4.2.1
- **Level**: SHOULD
- **Binds**: SP
- **Observable**: Yes. In the `<RequestedAuthnContext>` of the request, which the SP itself writes.
- **Precondition**: The SP sends a request.
- **Scope**: Out: binds the SP, not the IdP under test
- **Ambiguities**: [A-13](#a-13), [A-14](#a-14)

#### R-4.2.1-b

> […] SHOULD explicitly request exactly one of General MFA or Phishing-Resistant MFA and no other authentication context values.

- **Section**: 4.2.1
- **Level**: SHOULD
- **Binds**: SP
- **Observable**: Yes. In the `<RequestedAuthnContext>` of the request, which the SP itself writes.
- **Precondition**: The SP sends a request.
- **Scope**: Out: binds the SP, not the IdP under test
- **Ambiguities**: [A-13](#a-13), [A-23](#a-23)

#### R-4.2.1-c

> If the SP/RP is satisfied with either General MFA or Phishing-Resistant MFA, it SHOULD ask for General MFA.

- **Section**: 4.2.1
- **Level**: SHOULD
- **Binds**: SP
- **Observable**: No. The request does not say which strengths would satisfy the SP.
- **Precondition**: None: not observable.
- **Scope**: Out: binds the SP, not the IdP under test

#### R-4.2.1-d

> If Phishing-Resistant MFA is needed later, then it SHOULD explicitly request Phishing-Resistant MFA via a subsequent authentication request.

- **Section**: 4.2.1
- **Level**: SHOULD
- **Binds**: SP
- **Observable**: Partly. The later request is visible in `<RequestedAuthnContext>`; the need for it is not.
- **Precondition**: An earlier request for General MFA, then a need for Phishing-Resistant MFA.
- **Scope**: Out: binds the SP, not the IdP under test

### §4.2.2 IdP/OP Response Requirements

#### R-4.2.2.1-a

> If the SP/RP requests General MFA, then: If the IdP/OP performs General MFA, it MUST assert https://refeds.org/profile/mfa

- **Section**: 4.2.2.1
- **Level**: MUST
- **Binds**: IdP
- **Observable**: Yes. In the `<saml:AuthnContextClassRef>` of the assertion: the General MFA identifier. Another value next to it does not breach this quote; it breaches the decision on A-15, and is reported as such.
- **Precondition**: The SP requested only General MFA. The user completed General MFA without a phishing-resistant factor, now or earlier in an IdP session that is reused. The second factor may have been enrolled for the first time during the request, or its challenge skipped on a remembered device.
- **Scope**: In
- **Applies to**: IdPs that offer General MFA; *not applicable* to the rest (decision on [A-19](#a-19))
- **Ambiguities**: [A-1](#a-1), [A-8](#a-8), [A-13](#a-13), [A-15](#a-15), [A-17](#a-17)

#### R-4.2.2.1-b

> If the SP/RP requests General MFA, then: […] If the IdP/OP performs Phishing-Resistant MFA, it MUST only assert https://refeds.org/profile/mfa

- **Section**: 4.2.2.1
- **Level**: MUST
- **Binds**: IdP
- **Observable**: Yes. In the `<saml:AuthnContextClassRef>` of the assertion: the General MFA identifier is present.
- **Precondition**: The SP requested only General MFA. The user completed Phishing-Resistant MFA, now or earlier in an IdP session that is reused.
- **Scope**: In
- **Applies to**: IdPs that offer Phishing-Resistant MFA; *not applicable* to the rest (decision on [A-19](#a-19))
- **Ambiguities**: [A-13](#a-13)

#### R-4.2.2.1-c

> If the SP/RP requests General MFA, then: […] If the IdP/OP performs Phishing-Resistant MFA, it MUST only assert https://refeds.org/profile/mfa

- **Section**: 4.2.2.1
- **Level**: MUST
- **Binds**: IdP
- **Observable**: Yes. In the `<saml:AuthnContextClassRef>` of the assertion: no other identifier is present, the Phishing-Resistant one included (“only”). SAML allows one class reference in each `<AuthnContext>`, so this can fail only if the response has several `<AuthnStatement>` elements or assertions.
- **Precondition**: Same as R-4.2.2.1-b.
- **Scope**: In
- **Applies to**: IdPs that offer Phishing-Resistant MFA; *not applicable* to the rest (decision on [A-19](#a-19))
- **Ambiguities**: [A-13](#a-13), [A-15](#a-15)

#### R-4.2.2.1-d

> If the SP/RP requests General MFA, then: […] Otherwise, if it is reasonably possible to return a signal to the SP/RP, the IdP/OP instead MUST return a protocol-appropriate error indicating the request could not be fulfilled

- **Section**: 4.2.2.1
- **Level**: MUST
- **Binds**: IdP
- **Observable**: Partly. An error is visible in `<samlp:Status>`, and so is an assertion returned in its place, which is a breach. If no response arrives, the SP cannot tell “not yet” from “never” without a timeout and an operator (A-9).
- **Precondition**: The request carries only identifiers of the profile: General MFA, alone or together with Phishing-Resistant MFA. The IdP performed neither strength, for example because the user completed a single factor on a device that is not remembered. The IdP could send a response, and the user is no longer trying, which the operator declares (A-9). The cause does not matter.
- **Scope**: In
- **Ambiguities**: [A-1](#a-1), [A-8](#a-8), [A-9](#a-9), [A-23](#a-23), [A-29](#a-29)

#### R-4.2.2.2-a

> If the SP/RP requests Phishing-Resistant MFA, then: If the IdP/OP performs Phishing-Resistant MFA, it MUST assert https://refeds.org/profile/mfa/phr

- **Section**: 4.2.2.2
- **Level**: MUST
- **Binds**: IdP
- **Observable**: Yes. In the `<saml:AuthnContextClassRef>` of the assertion: the Phishing-Resistant identifier. Another value next to it does not breach this quote; it breaches the decision on A-15, and is reported as such.
- **Precondition**: The SP requested only Phishing-Resistant MFA. The user completed it, now or earlier in an IdP session that is reused.
- **Scope**: In
- **Applies to**: IdPs that offer Phishing-Resistant MFA; *not applicable* to the rest (decision on [A-19](#a-19))
- **Ambiguities**: [A-6](#a-6), [A-13](#a-13), [A-15](#a-15), [A-19](#a-19), [A-29](#a-29)

#### R-4.2.2.2-b

> If the SP/RP requests Phishing-Resistant MFA, then: […] Otherwise, if it is reasonably possible to return a signal to the SP/RP, the IdP/OP instead MUST return a protocol-appropriate error indicating the request could not be fulfilled

- **Section**: 4.2.2.2
- **Level**: MUST
- **Binds**: IdP
- **Observable**: Partly. An error is visible in `<samlp:Status>`, and so is an assertion returned in its place, which is a breach. If no response arrives, the SP cannot tell “not yet” from “never” without a timeout and an operator (A-9).
- **Precondition**: The SP requested only Phishing-Resistant MFA. The IdP did not perform it: the user completed a single factor, or General MFA only, or a remembered device replaced the phishing-resistant factor. The IdP could send a response, and the user is no longer trying, which the operator declares (A-9). The cause does not matter.
- **Scope**: In
- **Ambiguities**: [A-1](#a-1), [A-7](#a-7), [A-9](#a-9), [A-19](#a-19), [A-23](#a-23), [A-29](#a-29)

#### R-4.2.2.3-a

> An IdP MUST NOT assert any of these identifiers when a bypass or omission of one or more factors occurs (e.g., “fail open” for local service reliability).

- **Section**: 4.2.2.3
- **Level**: MUST NOT
- **Binds**: IdP
- **Observable**: Partly. An identifier in the `<saml:AuthnContextClassRef>` of the assertion is visible. The bypass happens inside the IdP, and the SP cannot know of it.
- **Precondition**: A factor was bypassed or omitted, and someone other than the SP knows it. For General MFA, a challenge skipped on a remembered device does not count; for Phishing-Resistant MFA, one that replaced the phishing-resistant factor does (A-1). For General MFA, a factor verified earlier in the same session is not omitted (A-5). The clause does not depend on what the SP requested.
- **Scope**: In
- **Ambiguities**: [A-1](#a-1), [A-5](#a-5), [A-28](#a-28)

### §4.2.3 Step-Up and Session Reuse Requirements

#### R-4.2.3.1-a

> If the SP/RP requests Phishing-Resistant MFA and the IdP/OP has an existing session that does not satisfy Phishing-Resistant MFA, the IdP/OP MUST perform additional authentication sufficient to satisfy Phishing-Resistant MFA requirements according to Section 4.2.2.2.

- **Section**: 4.2.3.1
- **Level**: MUST
- **Binds**: IdP
- **Observable**: Partly. The Phishing-Resistant identifier in the `<saml:AuthnContextClassRef>` of the assertion is visible, and so is an error. The error is a breach unless the operator declares that the authenticator was requested and failed (A-7).
- **Precondition**: The user has a phishing-resistant authenticator enrolled, which the operator declares. An IdP session exists, opened with a lower strength: a single factor or General MFA. The SP then requested Phishing-Resistant MFA.
- **Scope**: In
- **Applies to**: IdPs that offer Phishing-Resistant MFA; *not applicable* to the rest (decision on [A-19](#a-19))
- **Ambiguities**: [A-2](#a-2), [A-6](#a-6), [A-7](#a-7), [A-19](#a-19)

#### R-4.2.3.2-a

> If the SP/RP requests General MFA and the IdP/OP has an existing session that satisfies either General MFA or Phishing-Resistant MFA, and the SP/RP does not request a protocol-specific forced authentication, the IdP/OP MAY reuse the session as is […]

- **Section**: 4.2.3.2
- **Level**: MAY
- **Binds**: IdP
- **Observable**: Partly. An unchanged `AuthnInstant` suggests reuse, but only the user sees whether the IdP prompted. Reusing and not reusing both conform.
- **Precondition**: An IdP session exists that satisfies General or Phishing-Resistant MFA. The SP requested General MFA without `ForceAuthn`.
- **Scope**: In: record only. It cannot fail
- **Applies to**: IdPs that offer MFA, General or Phishing-Resistant; *not applicable* to the rest (decision on [A-19](#a-19))
- **Ambiguities**: [A-4](#a-4), [A-6](#a-6)

#### R-4.2.3.2-b

> […] the IdP/OP MAY reuse the session as is, returning the General MFA signal in its response […]

- **Section**: 4.2.3.2
- **Level**: Declarative
- **Binds**: IdP
- **Observable**: Yes. In the `<saml:AuthnContextClassRef>` of the assertion: the General MFA identifier, even if the session satisfies Phishing-Resistant MFA.
- **Precondition**: An IdP session exists that satisfies General or Phishing-Resistant MFA. The SP requested General MFA without `ForceAuthn`. The IdP reused the session.
- **Scope**: In
- **Effective level**: MUST, by R-4.2.2.1-a to R-4.2.2.1-c: a failure is a breach.
- **Applies to**: IdPs that offer MFA, General or Phishing-Resistant; *not applicable* to the rest (decision on [A-19](#a-19))

#### R-4.2.3.2-c

> […] the IdP/OP MAY reuse the session as is […] subject to the authentication time signalling requirements in Section 4.2.4.

- **Section**: 4.2.3.2
- **Level**: Declarative
- **Binds**: IdP
- **Observable**: Partly. In `AuthnInstant`, within the limits given for each entry of §4.2.4.
- **Precondition**: An IdP session exists that satisfies General or Phishing-Resistant MFA. The SP requested General MFA without `ForceAuthn`. The IdP reused the session.
- **Scope**: In
- **Effective level**: that of each entry of §4.2.4: MUST for R-4.2.4.1-a, SHOULD or SHOULD NOT for the rest.
- **Applies to**: IdPs that offer MFA, General or Phishing-Resistant; *not applicable* to the rest (decision on [A-19](#a-19))

### §4.2.4 Authentication Time Requirements

#### R-4.2.4-a

> […] an IdP SHOULD set a protocol-specific field indicating the time of authentication to the earliest time within an SSO session that a user first successfully completed an authentication step that required user interaction.

- **Section**: 4.2.4
- **Level**: SHOULD
- **Binds**: IdP
- **Observable**: Partly. `AuthnInstant` is visible. The time of each step is not: the SP knows only when it sent the request and got the response, by its own clock. A time in the future shows a departure, allowing for the difference between clocks.
- **Precondition**: The user completed at least one interactive step. The start of the IdP session and the time of each step are known. The response carries an identifier, and the first step contributed to its strength; the time of other values is not judged. After a forced authentication, or if the IdP asked for all the factors again, A-3 says which times are accepted.
- **Scope**: In
- **Ambiguities**: [A-2](#a-2), [A-3](#a-3), [A-5](#a-5), [A-25](#a-25), [A-27](#a-27)

#### R-4.2.4-b

> […] this disqualifies setting the time of authentication based only on the presence of a browser cookie as a challenge bypass mechanism (e.g., “Remember me”).

- **Section**: 4.2.4
- **Level**: SHOULD (no keyword of its own; takes the level of R-4.2.4-a by the decision on [A-18](#a-18))
- **Binds**: IdP
- **Observable**: Partly. `AuthnInstant` is visible; that a cookie replaced a challenge is seen only by the user.
- **Precondition**: An identifier of the profile is requested or asserted (A-25). The IdP offers such a feature, and it replaced a challenge in this authentication.
- **Scope**: In
- **Ambiguities**: [A-1](#a-1), [A-18](#a-18), [A-25](#a-25)

#### R-4.2.4-c

> When configuring software to support this Profile, a deployer SHOULD prevent such features from influencing the authentication time value.

- **Section**: 4.2.4
- **Level**: SHOULD
- **Binds**: Deployer
- **Observable**: No. Configuration is internal to the IdP. Its effect on `AuthnInstant` is covered by R-4.2.4-b and R-4.2.4.4-a.
- **Precondition**: None: not observable.
- **Scope**: Manual check
- **Applies to**: IdPs that offer MFA, General or Phishing-Resistant; *not applicable* to the rest (decision on [A-25](#a-25))

#### R-4.2.4.1-a

> If an IdP/OP asserts General MFA or Phishing-Resistant MFA, it MUST also set the protocol-specific “time of authentication” value (e.g., AuthnInstant in SAML, auth_time in OIDC).

- **Section**: 4.2.4.1
- **Level**: MUST
- **Binds**: IdP
- **Observable**: Yes. `AuthnInstant` is present in every `<AuthnStatement>` that carries either identifier. SAML already makes the attribute mandatory, so this fails only with an invalid assertion.
- **Precondition**: The IdP asserted either identifier.
- **Scope**: In
- **Applies to**: IdPs that offer MFA, General or Phishing-Resistant; *not applicable* to the rest (decision on [A-19](#a-19))
- **Ambiguities**: [A-16](#a-16), [A-20](#a-20), [A-28](#a-28)

#### R-4.2.4.2-a

> The authentication time SHOULD represent the earliest time during the current session at which the user satisfied any required factor involving user interaction.

- **Section**: 4.2.4.2
- **Level**: SHOULD
- **Binds**: IdP
- **Observable**: Partly. Same limits as R-4.2.4-a.
- **Precondition**: The IdP asserted either identifier. The start of the session and the time of each factor are known. The first factor contributed to the asserted strength. After a forced authentication, or if the IdP asked for all the factors again, A-3 says which times are accepted.
- **Scope**: In
- **Applies to**: IdPs that offer MFA, General or Phishing-Resistant; *not applicable* to the rest (decision on [A-19](#a-19))
- **Ambiguities**: [A-2](#a-2), [A-3](#a-3), [A-5](#a-5), [A-16](#a-16), [A-27](#a-27)

#### R-4.2.4.3-a

> Any factor contributing to that timestamp SHOULD require interaction by the user (e.g., entering a password, approving a push, touching a security key).

- **Section**: 4.2.4.3
- **Level**: SHOULD
- **Binds**: IdP
- **Observable**: No. `AuthnInstant` does not say which factor it comes from.
- **Precondition**: None: not observable.
- **Scope**: Manual check
- **Applies to**: IdPs that offer MFA, General or Phishing-Resistant; *not applicable* to the rest (decision on [A-19](#a-19))

#### R-4.2.4.4-a

> The IdP/OP SHOULD NOT reset or advance the “time of authentication” solely based on passive session reuse (e.g., presence of a cookie, “Remember me” features).

- **Section**: 4.2.4.4
- **Level**: SHOULD NOT
- **Binds**: IdP
- **Observable**: Partly. `AuthnInstant` is compared between two assertions of the same IdP session. A later one shows a departure only if the operator vouches that there was no interaction.
- **Precondition**: The SP already holds an assertion with either identifier. A second request was answered from the same session, with no interaction by the user. Both assertions carry the same identifier, and there was no forced authentication in between, nor was that strength completed again (A-3).
- **Scope**: In
- **Applies to**: IdPs that offer MFA, General or Phishing-Resistant; *not applicable* to the rest (decision on [A-19](#a-19))
- **Ambiguities**: [A-1](#a-1), [A-3](#a-3)

### §4.2.5 Forced Authentication

#### R-4.2.5-a

> Upon receiving a protocol-specific authentication request asking for forced authentication of a user, an IdP SHOULD immediately authenticate the user […]

- **Section**: 4.2.5
- **Level**: SHOULD
- **Binds**: IdP
- **Observable**: Partly. A time not earlier than the request suggests a new authentication, but the SP cannot tell it from a time moved without authenticating (R-4.2.4.4-a). An earlier time is accepted too and shows nothing (A-3). The suite records which one it gets; whether the user was authenticated is for the operator to say.
- **Precondition**: An identifier of the profile is requested or asserted (A-25). An IdP session exists. The SP sent a request with `ForceAuthn`.
- **Scope**: In
- **Ambiguities**: [A-3](#a-3), [A-4](#a-4), [A-5](#a-5), [A-25](#a-25), [A-26](#a-26)

#### R-4.2.5-b

> Upon receiving a protocol-specific authentication request asking for forced authentication of a user, an IdP SHOULD immediately authenticate the user using all required authentication factors […]

- **Section**: 4.2.5
- **Level**: SHOULD
- **Binds**: IdP
- **Observable**: No. The assertion does not list the factors used; only the user sees the prompts.
- **Precondition**: None: not observable. The manual check covers only exchanges where an identifier of the profile is requested or asserted (A-25).
- **Scope**: Manual check
- **Applies to**: IdPs that offer MFA, General or Phishing-Resistant; *not applicable* to the rest (decision on [A-25](#a-25))
- **Ambiguities**: [A-1](#a-1), [A-5](#a-5), [A-25](#a-25)

#### R-4.2.5-c

> Upon receiving a protocol-specific authentication request asking for forced authentication of a user, an IdP SHOULD immediately authenticate the user using all required authentication factors, each requiring user interaction.

- **Section**: 4.2.5
- **Level**: SHOULD
- **Binds**: IdP
- **Observable**: No. Only the user sees the interaction.
- **Precondition**: None: not observable. The manual check covers only exchanges where an identifier of the profile is requested or asserted (A-25).
- **Scope**: Manual check
- **Applies to**: IdPs that offer MFA, General or Phishing-Resistant; *not applicable* to the rest (decision on [A-25](#a-25))
- **Ambiguities**: [A-1](#a-1), [A-5](#a-5), [A-25](#a-25)

### §4.2.6 Error Handling

#### R-4.2.6-a

> If an IdP/OP cannot satisfy the requested authentication strength, it SHOULD return an error response rather than leaving the user stranded.

- **Section**: 4.2.6
- **Level**: SHOULD
- **Binds**: IdP
- **Observable**: Partly. An error response is visible. If none arrives, the SP cannot tell “not yet” from “never” without a timeout and an operator (A-9).
- **Precondition**: The IdP cannot satisfy the requested strength, in a case that §4.2.2.1 and §4.2.2.2 do not cover; where they do, their MUST applies instead (A-9). Few cases are left: a requested strength that is not of the profile, or no way to send a response.
- **Scope**: In
- **Ambiguities**: [A-9](#a-9), [A-23](#a-23)

#### R-4.2.6-b

> Any error MUST follow the conventions of the underlying protocol (e.g., SAML \<StatusCode\>, OIDC error response) […]

- **Section**: 4.2.6
- **Level**: MUST
- **Binds**: IdP
- **Observable**: Yes. In `<samlp:Status>` and its `<StatusCode>`. The conventions themselves are in [SAMLCore], not in the profile. The suite covers this MUST only in part: of the conventions, it checks only that the top-level code is not `Success` (A-11).
- **Precondition**: The IdP returned an error, whatever its cause.
- **Scope**: In
- **Ambiguities**: [A-11](#a-11)

#### R-4.2.6-c

> Any error […] SHOULD clearly indicate that the requested authentication strength could not be satisfied.

- **Section**: 4.2.6
- **Level**: SHOULD
- **Binds**: IdP
- **Observable**: Yes. In `<samlp:Status>`; for SAML, R-4.3-h fixes the code.
- **Precondition**: The IdP returned an error because it could not satisfy the requested strength.
- **Scope**: In
- **Ambiguities**: [A-10](#a-10), [A-24](#a-24)

### §4.3 SAML 2.0 Protocol Binding

#### R-4.3-a

> In SAML 2.0, authentication requirements and results are expressed using Authentication Context as defined in **\[SAMLAuthnContext\]** and **\[SAMLCore\]**.

- **Section**: 4.3
- **Level**: Declarative
- **Binds**: Both
- **Observable**: Partly. In `<RequestedAuthnContext>` of the request and `<AuthnContext>` of the assertion, with the limits of R-4.3-c.
- **Precondition**: The SP requested a strength, or the IdP asserted one.
- **Scope**: In
- **Effective level**: MUST, by R-4.3-c in assertions and by R-4.3-b in requests: a failure is a breach.

#### R-4.3-b

> One of the values defined in Section 4.1 MUST be used as Authentication Context Class Reference (\<saml:AuthnContextClassRef\>) in SAML requests […] to signal the required or achieved authentication strength.

- **Section**: 4.3
- **Level**: MUST
- **Binds**: SP
- **Observable**: Yes. In the `<RequestedAuthnContext>` of the request, which the SP itself writes.
- **Precondition**: The SP signals that it requires General or Phishing-Resistant MFA.
- **Scope**: Out: binds the SP, not the IdP under test
- **Ambiguities**: [A-14](#a-14)

#### R-4.3-c

> One of the values defined in Section 4.1 MUST be used as Authentication Context Class Reference (\<saml:AuthnContextClassRef\>) […] in SAML assertions to signal the required or achieved authentication strength.

- **Section**: 4.3
- **Level**: MUST
- **Binds**: IdP
- **Observable**: Partly. In the `<saml:AuthnContextClassRef>` of the assertion. The SP can only catch a value that is almost the identifier (white space, case, a trailing slash): any other value may mean that the IdP is not signalling the strength (A-12).
- **Precondition**: The IdP signals that General or Phishing-Resistant MFA was achieved.
- **Scope**: In
- **Applies to**: IdPs that offer MFA, General or Phishing-Resistant; *not applicable* to the rest (decision on [A-19](#a-19))
- **Ambiguities**: [A-12](#a-12), [A-28](#a-28)

#### R-4.3-d

> The Comparison XML attribute in the \<RequestedAuthnContext\> element SHOULD be set to exact when using this Profile.

- **Section**: 4.3
- **Level**: SHOULD
- **Binds**: SP
- **Observable**: Yes. In the `Comparison` attribute of the request, which the SP itself writes.
- **Precondition**: The SP sends a request with `<RequestedAuthnContext>`.
- **Scope**: Out: binds the SP, not the IdP under test
- **Ambiguities**: [A-13](#a-13)

#### R-4.3-e

> Authentication time, as discussed in Section 4.2.4, is signalled by means of the AuthnInstant attribute in an \<AuthnStatement\> element.

- **Section**: 4.3
- **Level**: Declarative (binding; decision on [A-18](#a-18))
- **Binds**: IdP
- **Observable**: Yes. In `AuthnInstant`.
- **Precondition**: The IdP returned an assertion that signals a time of authentication.
- **Scope**: In
- **Effective level**: MUST, by R-4.2.4.1-a: a failure is a breach.
- **Ambiguities**: [A-18](#a-18)

#### R-4.3-f

> Forced authentication, as discussed in Section 4.2.5, is signalled by means of the ForceAuthn attribute in an \<AuthnRequest\> element.

- **Section**: 4.3
- **Level**: Declarative (binding; decision on [A-18](#a-18))
- **Binds**: Both
- **Observable**: Partly. The SP writes the attribute. That the IdP recognised it shows only through R-4.2.5-a.
- **Precondition**: An IdP session exists. The SP sent a request with `ForceAuthn`.
- **Scope**: In
- **Effective level**: for the IdP, SHOULD, by R-4.2.5-a: a failure is a deviation. For the SP, binding, by A-18.
- **Ambiguities**: [A-3](#a-3), [A-18](#a-18)

#### R-4.3-g

> IdPs and SPs are encouraged to use the *SAML V2.0 Metadata Deployment Profile for errorURL* **\[ErrorURL\]** to facilitate a better user experience.

- **Section**: 4.3
- **Level**: Declarative (a recommendation; decision on [A-18](#a-18))
- **Binds**: Both
- **Observable**: Partly. Not in the request or the response, but in the metadata of the IdP, which the SP normally holds: the suite looks for `errorURL`. Its presence does not show that the rest of [ErrorURL] is followed.
- **Precondition**: The SP has the metadata of the IdP.
- **Scope**: In: automatic check, for information only. The half that binds the SP is out
- **Effective level**: recommendation. Its absence is reported as information.
- **Ambiguities**: [A-18](#a-18)

#### R-4.3-h

> When signalling a failure to understand or satisfy a request for context classes defined in this Profile, the error response MUST contain the second-level \<StatusCode\> value of urn:oasis:names:tc:SAML:2.0:status:NoAuthnContext […]

- **Section**: 4.3
- **Level**: MUST
- **Binds**: IdP
- **Observable**: Yes, for a failure to **satisfy**. In the `<StatusCode>` nested in the top-level `<StatusCode>`, which must not be `Success`.
- **Precondition**: The SP requested either identifier. The IdP understood it, could not satisfy it and returned an error for that reason.
- **Scope**: In
- **Ambiguities**: [A-10](#a-10), [A-11](#a-11), [A-24](#a-24)

#### R-4.3-i

> When signalling a failure to understand or satisfy a request for context classes defined in this Profile, the error response MUST contain the second-level \<StatusCode\> value of urn:oasis:names:tc:SAML:2.0:status:NoAuthnContext […]

- **Section**: 4.3
- **Level**: MUST
- **Binds**: IdP
- **Observable**: Partly, for a failure to **understand**. The nested `<StatusCode>` is visible, but it is the same as for R-4.3-h, so the SP cannot tell the two causes apart.
- **Precondition**: The SP requested an identifier that the IdP does not recognise, and the IdP returned an error for that reason.
- **Scope**: In
- **Ambiguities**: [A-10](#a-10), [A-11](#a-11), [A-19](#a-19)

### §4.4 OpenID Connect 1.0 Binding

#### R-4.4-a

> The acr claim is used to communicate this more abstractly and is used by this Profile.

- **Section**: 4.4
- **Level**: Declarative
- **Binds**: Both
- **Observable**: No. Not part of a SAML exchange.
- **Precondition**: None: not observable.
- **Scope**: Out: OpenID Connect binding; the suite speaks SAML only
- **Effective level**: MUST, by R-4.4-b and R-4.4-c: a failure is a breach.

#### R-4.4-b

> One of the values defined in Section 4.1 MUST be used as the acr claim value in requests and responses to signal the required or achieved authentication strength.

- **Section**: 4.4
- **Level**: MUST
- **Binds**: SP
- **Observable**: No. Not part of a SAML exchange. This entry is the use in **requests**.
- **Precondition**: None: not observable.
- **Scope**: Out: OpenID Connect binding; the suite speaks SAML only
- **Ambiguities**: [A-22](#a-22)

#### R-4.4-c

> One of the values defined in Section 4.1 MUST be used as the acr claim value in requests and responses to signal the required or achieved authentication strength.

- **Section**: 4.4
- **Level**: MUST
- **Binds**: IdP
- **Observable**: No. Not part of a SAML exchange. This entry is the use in **responses**.
- **Precondition**: None: not observable.
- **Scope**: Out: OpenID Connect binding; the suite speaks SAML only

#### R-4.4-d

> […] an OP supporting this Profile MUST support the claims parameter request feature in conjunction with an RP requesting the acr claim with the essential flag set to true.

- **Section**: 4.4
- **Level**: MUST
- **Binds**: IdP
- **Observable**: No. Not part of a SAML exchange.
- **Precondition**: None: not observable.
- **Scope**: Out: OpenID Connect binding; the suite speaks SAML only
- **Ambiguities**: [A-22](#a-22)

#### R-4.4-e

> Authentication time, as discussed in Section 4.2.4, is signalled by means of the auth_time claim.

- **Section**: 4.4
- **Level**: Declarative (binding; decision on [A-18](#a-18))
- **Binds**: IdP
- **Observable**: No. Not part of a SAML exchange.
- **Precondition**: None: not observable.
- **Scope**: Out: OpenID Connect binding; the suite speaks SAML only
- **Effective level**: MUST, by R-4.2.4.1-a: a failure is a breach.
- **Ambiguities**: [A-18](#a-18)

#### R-4.4-f

> Forced authentication, as discussed in Section 4.2.5, is signalled by means of the prompt and/or max_age request parameters […]

- **Section**: 4.4
- **Level**: Declarative (binding; decision on [A-18](#a-18))
- **Binds**: Both
- **Observable**: No. Not part of a SAML exchange.
- **Precondition**: None: not observable.
- **Scope**: Out: OpenID Connect binding; the suite speaks SAML only
- **Effective level**: for the IdP, SHOULD, by R-4.2.5-a: a failure is a deviation. For the SP, binding, by A-18.
- **Ambiguities**: [A-18](#a-18)

#### R-4.4-g

> When signalling a failure to understand or satisfy a request for any acr claim value defined in this Profile, the error response MUST contain the unmet_authentication_requirements status value […]

- **Section**: 4.4
- **Level**: MUST
- **Binds**: IdP
- **Observable**: No. Not part of a SAML exchange. This entry is the failure to **satisfy**.
- **Precondition**: None: not observable.
- **Scope**: Out: OpenID Connect binding; the suite speaks SAML only
- **Ambiguities**: [A-21](#a-21)

#### R-4.4-h

> When signalling a failure to understand or satisfy a request for any acr claim value defined in this Profile, the error response MUST contain the unmet_authentication_requirements status value […]

- **Section**: 4.4
- **Level**: MUST
- **Binds**: IdP
- **Observable**: No. Not part of a SAML exchange. This entry is the failure to **understand**.
- **Precondition**: None: not observable.
- **Scope**: Out: OpenID Connect binding; the suite speaks SAML only
- **Ambiguities**: [A-21](#a-21)

#### R-4.4-i

> […] the error response MUST contain the unmet_authentication_requirements status value with an error_description as applicable to the situation.

- **Section**: 4.4
- **Level**: MUST
- **Binds**: IdP
- **Observable**: No. Not part of a SAML exchange. This entry is the description.
- **Precondition**: None: not observable.
- **Scope**: Out: OpenID Connect binding; the suite speaks SAML only

## Text without an entry

Sentences of sections 3 and 4 that create no obligation, and one passage of §1.5.1 that reads like one.

| Section | Text | Why it has no entry |
|---|---|---|
| 1.5.1 | “When using this Profile, one must strictly adhere to the semantics described in Sections 3 and 4.” […] “Using any of the values defined in this Profile to signal compliance with an organisation’s internal policies is not appropriate.” | Section 1 is informative. It reads as a rule on the use of the identifiers, and an SP cannot observe it. |
| 3 | “Multi-factor authentication refers to the use of multiple, discrete factors…” | General description; the text itself says it is not enough and defines the rest. |
| 3.2 | Guidance: “Independence means that access to one factor does not by itself grant access to or allow the replacement of the other factor.” | Explains R-3.2-b and R-3.2-c; Guidance adds no requirement (A-18). |
| 3.2 | Guidance: “For example, possession of a Single-Factor device by itself cannot be used to reset a “first factor” password if independence is to be maintained.” | Example of what R-3.2-c rules out. |
| 3.2 | Guidance: “Another precluded example is where the user’s “first factor” password grants access to a virtual telecom device that receives SMS OTPs acting as the “second factor”, allowing registration of additional devices without MFA.” | Example of what R-3.2-b and R-3.2-c rule out. |
| 3.3 | “[…] it is important to accurately communicate a well-defined notion of “freshness of authentication” to relying parties.” | States an aim and points to §4.2.4 for the requirements. |
| 4 | “This Section defines the runtime signalling semantics for **General MFA (MFA)** and **Phishing-Resistant MFA (PHR)**.” | Says what the section contains. |
| 4 | “These requirements apply to all conformant Identity Providers (IdPs/OPs) and Service Providers (SPs/RPs).” | Says who is bound by the section. Reflected in the field “Binds”. |
| 4.2.2 | “The following normative rules govern…” | Introduces the clauses. |
| 4.2.4 | “This Profile does not impose elapsed-time constraints…” | States that there is no obligation: an old time of authentication is not in itself a breach. |
| 4.2.4 | “The following protocol-agnostic rules apply…” | Introduces the clauses; limits them to assertions of either identifier. |
| 4.3 | Guidance: “Using other Comparison values will often result in unpredictable behaviour or failures.” | Gives the reason for R-4.3-d; Guidance adds no requirement (A-18). |
| 4.4 | “In OpenID Connect, authentication requirements and results are expressed using the acr and amr claims.” | Describes OpenID Connect; the claim that the profile uses is in R-4.4-a. |
| 4.4 | “Use of the amr claim is outside the scope of this Profile.” | Excludes a claim. |
| 4.4 | The two mechanisms to request `acr`, and “Using both together results in unspecified behaviour.” | Describes OpenID Connect; the obligation is R-4.4-d. |
| 4.4 | “Examples of this can be found in Appendix A.” | Points to the examples. |
| 4.4 | “…the latter in particular provides more fine-grained control than the equivalent SAML feature.” | Comment. |

## Ambiguities

Points where the text allows more than one reading, or two clauses clash. The order of the readings is not a
preference. **Entries** lists the entries whose reading depends on the point; those that cite it only in
**Applies to** are not repeated. All have a **Decision** by the maintainer.

**Criterion**: each point is decided by the first of these that settles it.

1. The text of the profile.
2. Where it is silent or allows two readings, the REFEDS *Practitioner’s Guide for REFEDS Multi-Factor Authentication
   Profile v2.0* (V1.0, 10 June 2026).
3. Where neither settles it, an explicit decision of the maintainer: A-1, A-5 and A-9.
4. Where none of the three exists, the suite does not judge the behaviour: it reports no breach and no departure, and
   records it for information.

No other source is used.

### A-1

**“Remember me”: bypass of a factor or passive session reuse?**

§4.2.2.3 forbids both identifiers when “a bypass or omission of one or more factors occurs”. §4.2.4 calls “Remember me” a “challenge bypass mechanism”, but only limits its effect on the time of authentication. §4.2.4.4 lists it as an example of “passive session reuse”.

1. It is a bypass. An IdP that skips the second factor on a remembered device must not assert either identifier.
2. It is reuse of an earlier authentication. The IdP may assert the identifier, as long as the time does not move.

**Consequence**: The same response is a breach of a MUST NOT under the first reading and conforms under the second.

**Entries**: R-4.2.2.1-a, R-4.2.2.1-d, R-4.2.2.2-b, R-4.2.2.3-a, R-4.2.4-b, R-4.2.4.4-a, R-4.2.5-b, R-4.2.5-c

**Decision** (2026-12-23): Reading 2, for General MFA. An IdP that skips the second-factor challenge on a remembered device may assert the identifier. Asking for the factor again also conforms. The suite accepts both and records which one happened. It does not extend to Phishing-Resistant MFA: asserting that identifier when a remembered device replaced the phishing-resistant factor is a breach. Source: Maintainer’s decision, based on the purpose of the profile; the guide does not cover the case.

- **Report**: met, like any other requirement that is followed. The reason says that the second factor was skipped on a remembered device.
- **Reason**: General MFA is meant to make a stolen or guessed password insufficient (§1.4). That holds on a remembered device, because someone who has only the password does not have the device. The example in §4.2.2.3, “fail open”, is a factor that is missing, not one that is remembered. §4.2.4.4 mentions “Remember me” among the rules that apply when asserting, and the profile sets no limit on the age of the factors (§4.2.4).
- **Phishing-Resistant MFA**: §3.5 requires that the factor does not rely on anything a remote attacker could capture or replay, and a browser cookie, as defined in §2, is valid without additional cryptographic proof.
- **Time**: it should not move because of the remembered device (§4.2.4, §4.2.4.4). This is a recommendation, not a condition to assert the identifier, in line with A-16.
- **Against this reading**: §3.1 asks for two factors in the authentication of “the user’s current session”, and in a new session on a remembered device the user gives only one. §4.2.4 calls “Remember me” a “challenge bypass mechanism”, and §4.2.2.3 forbids asserting after “a bypass”. They do not rule it out: the profile neither limits the age of the factors nor defines when a session ends (A-27), and §4.2.4.4 treats “Remember me” as passive reuse, among the rules that apply when asserting.
- **Limit**: with forced authentication the cookie does not replace the factor; §4.2.5 asks for user interaction in each one.
- **Unchanged**: R-4.2.2.3-a still covers the omission of a factor without a remembered device.
- **Reading 1** is stricter and always conforms: an IdP may refuse to assert the identifier on a remembered device.

### A-2

**Which step sets the time of authentication, above all after a step-up**

§4.2.4 says the earliest time in the SSO session that the user completed “an authentication step that required user interaction”. §4.2.4.2 says the earliest time in the current session that the user satisfied “any required factor”.

1. Any interactive step counts. A password at T0 followed by a step-up at T1 gives T0.
2. Only factors required for the asserted strength count. If the step-up at T1 did not rely on the password, the time is T1.

**Consequence**: Both clauses are SHOULD. After a step-up, one value can follow one clause and not the other.

**Entries**: R-4.2.4-a, R-4.2.4.2-a, R-4.2.3.1-a

**Decision** (2026-12-23): The time is that of the first user interaction that contributed to the asserted strength. A password at T0 and a second factor at T1 give T0 if the password is part of the asserted MFA. If the earlier step did not contribute, both values are accepted and the suite does not judge it. After a forced authentication, see A-3. Source: the profile, §4.2.4.2; *Practitioner’s Guide for REFEDS Multi-Factor Authentication Profile v2.0*, V1.0, §2.3 and §5.

### A-3

**Does forced authentication move the time of authentication?**

§4.2.5 asks the IdP to authenticate the user again. §4.2.4 and §4.2.4.2 ask for the earliest time in the session. §4.2.4.4 only rules out a change based “solely” on passive reuse. No clause says whether a forced authentication starts a new session.

1. It starts a new session, or a new count: `AuthnInstant` is the time of the forced authentication.
2. The session goes on: `AuthnInstant` keeps the original time, even though the user has just authenticated.

**Consequence**: `AuthnInstant` is the only trace of a forced authentication in the response. Under the second reading the SP cannot observe R-4.2.5-a at all.

**Entries**: R-4.2.5-a, R-4.2.4-a, R-4.2.4.2-a, R-4.2.4.4-a, R-4.3-f

**Decision** (2026-12-23): Neither reading is chosen. After a forced authentication, both its time and the earlier time of the session are accepted, in that response and in later ones. Neither is reported as a departure, and the suite records which one the IdP sends. Source: criterion 4.

- **Reason**: §4.2.4 and §4.2.4.2 literally ask for the earliest time in the session, and the profile does not say that a forced authentication starts a new session (A-27).
- **Still checked**: the time is not in the future.
- **Without forced authentication**: if the IdP asks on its own for all the factors of the asserted MFA again, the suite also accepts both times, the earliest and the new one.
- **Other values**: the time of a response with a value that is not of the profile is not judged.

### A-4

**Is session reuse forbidden, or only discouraged, when the SP forces authentication?**

§4.2.3.2 allows reuse when the SP “does not request a protocol-specific forced authentication”. §4.2.5 says the IdP SHOULD authenticate the user when it does.

1. The permission is limited to requests without forced authentication, so reuse is forbidden with it.
2. §4.2.5 is the rule for that case, and it is a SHOULD: reuse is a deviation, not a breach.

**Consequence**: An IdP that ignores `ForceAuthn` either fails the profile or departs from a recommendation.

**Entries**: R-4.2.3.2-a, R-4.2.5-a

**Decision** (2026-12-23): Reading 2. Reusing the session despite forced authentication departs from a SHOULD (§4.2.5); it is not a breach. §4.2.3.2 does not give permission, but the only express rule for the case is a SHOULD. Source: the profile, §4.2.3.2 and §4.2.5.

### A-5

**“All required authentication factors”: required by what?**

§4.2.5 does not say what sets the required factors, and it does not mention the requested strength.

1. The strength the SP requested in the same request.
2. The policy of the IdP for that user or SP.
3. The strength the IdP asserts in the response.

**Consequence**: They differ when the forced request names no strength: under the first reading nothing in the profile requires more than one factor; under the third, asserting MFA requires all its factors again. It is a SHOULD in every reading.

**Entries**: R-4.2.2.3-a, R-4.2.4-a, R-4.2.4.2-a, R-4.2.5-a, R-4.2.5-b, R-4.2.5-c

**Decision** (2026-12-23): Reading 1 if the forced request names a strength: the required factors are those of that strength. Reading 2 if it names none: the policy of the IdP decides, as it would without the profile, and the suite does not judge how many factors it asked for. In that second case, the IdP may ask for a single factor and answer with the General MFA identifier, supported by a second factor verified earlier in the same session: it conforms. Source: Maintainer’s decision.

- **Reason**: an SP that does not ask for MFA should not cause behaviour that the user does not expect.
- **Reason for the last case**: the SP asked for a new authentication, not for MFA, and gets it. The identifier is true for the session (§3.1), and the profile sets no limit on the age of the factors (§4.2.4). This is in line with A-12 and A-1.
- **Limits**: a forced request that names a strength needs all the factors of that strength. The last case does not extend to the Phishing-Resistant identifier by means of a remembered device (A-1).
- **Time in the last case**: both the earlier time and that of the forced authentication are accepted, and the suite records which one the IdP sends (A-3).

### A-6

**May the IdP reuse a session for a Phishing-Resistant MFA request?**

§4.2.3.2 allows reuse only for General MFA requests. §4.2.3.1 covers Phishing-Resistant requests only when the session does not satisfy them. A session that already satisfies them is not covered.

1. Reuse is allowed: nothing forbids it, and §4.2.4 sets no limit on the age of the authentication.
2. Reuse is not allowed: the permission is given for General MFA only, so the IdP has to perform Phishing-Resistant MFA again (§4.2.2.2, “performs”).

**Consequence**: Decides whether a response with the Phishing-Resistant identifier and no new prompt conforms.

**Entries**: R-4.2.2.2-a, R-4.2.3.1-a, R-4.2.3.2-a

**Decision** (2026-12-23): Reading 1. A session that already satisfies Phishing-Resistant MFA may be reused for a Phishing-Resistant MFA request. Source: *Practitioner’s Guide for REFEDS Multi-Factor Authentication Profile v2.0*, V1.0, §3.3, case 5.

### A-7

**Step-up to Phishing-Resistant MFA when the user cannot complete it**

§4.2.3.1 says the IdP MUST perform the additional authentication, with no exception. §4.2.2.2 and §4.2.6 allow for an IdP that cannot, and ask for an error.

1. The reference to §4.2.2.2 brings in its error case: an error conforms.
2. The IdP must at least attempt the step-up: an error returned without prompting the user is a breach.

**Consequence**: Decides whether an immediate error conforms when the user has a session and could have stepped up.

**Entries**: R-4.2.3.1-a, R-4.2.2.2-b

**Decision** (2026-12-23): Reading 2, if the user has a phishing-resistant authenticator enrolled. §4.2.2.2 says what to answer; §4.2.3.1 says what to do before answering when there is a session of a lower strength. An error returned without having asked for the authenticator breaches §4.2.3.1. An error after asking for it and failing conforms, by the reference to §4.2.2.2. If the user has none enrolled, R-4.2.3.1-a does not judge an immediate error. Source: Maintainer’s decision, revised after an independent review; the profile, §4.2.2.2 and §4.2.3.1.

- **Enrolment**: the SP cannot see it. The operator declares it as a precondition of the scenario.

### A-8

**General MFA requested over a single-factor session**

§4.2.3 has no clause for this case. Appendix A.1.2 (informative) presents it as a “step-up”.

1. By analogy with §4.2.3.1, the IdP has to ask for the missing factor.
2. Only §4.2.2.1 applies: the IdP either performs General MFA or returns an error, and need not attempt it.

**Consequence**: Decides whether an error without a prompt conforms when the user has a second factor.

**Entries**: R-4.2.2.1-a, R-4.2.2.1-d

**Decision** (2026-12-23): Reading 2. Asking only for the missing factor is up to the IdP. An error without asking for it conforms. Source: *Practitioner’s Guide for REFEDS Multi-Factor Authentication Profile v2.0*, V1.0, §2.2.

### A-9

**Is returning an error a MUST or a SHOULD?**

§4.2.2.1 and §4.2.2.2 say the IdP MUST return an error “if it is reasonably possible”. §4.2.6 says it SHOULD when it cannot satisfy the requested strength. “Reasonably possible” is not defined.

1. §4.2.2 is the rule and §4.2.6 repeats it in weaker words: no error where one was possible is a breach.
2. §4.2.6 covers what is left, the cases where an error was not reasonably possible.
3. §4.2.6 is the specific clause on errors and sets the level: a missing error is a deviation only.

**Consequence**: Decides the result when the user ends on an IdP page and the SP gets nothing, and who judges what was possible.

**Entries**: R-4.2.2.1-d, R-4.2.2.2-b, R-4.2.6-a

**Decision** (2026-12-23): Reading 2. “Reasonably possible” means that sending the response is technically possible. If the SP requested General or Phishing-Resistant MFA, the IdP does not perform it and it can send a response, the error is a MUST, whatever the cause (§4.2.2). §4.2.6 is the general recommendation for the cases that §4.2.2.1 and §4.2.2.2 do not cover. If the IdP answers the SP without having performed the requested MFA, the answer must be the error; an assertion with another value is a breach. Source: Maintainer’s decision, revised after an independent review; the profile does not define “reasonably possible”.

- **Reason**: the text does not distinguish between causes. A MUST limited to what the IdP cannot do by itself, without the user, is not in it.
- **While the user is still trying** (retrying a code, enrolling or recovering a factor), the IdP has not yet failed to satisfy the request and there is nothing to judge. The profile does not define when the user stops trying: the operator declares it, and a user left with no way forward or back counts as a breach only from then on.
- **What is left for §4.2.6**: almost nothing that the suite can test, only a requested strength that is not of the profile. If no response can be sent, there is nothing to observe.
- **Not covered**: a request that mixes an identifier of the profile with another value (A-23).
- **Content of the error**: when the IdP returns it, A-10 applies.

### A-10

**Is the content of the error a MUST or a SHOULD?**

§4.2.6 says any error SHOULD clearly indicate that the strength could not be satisfied. §4.3 says the response MUST contain the second-level status `NoAuthnContext` when it signals that failure.

1. For SAML, §4.3 makes the recommendation mandatory: any other status is a breach.
2. §4.3 applies only once the IdP chooses to signal that failure. An IdP that returns a generic error departs from §4.2.6 but does not breach §4.3.

**Consequence**: Decides the result for an error with another second-level status, or with none.

**Entries**: R-4.2.6-c, R-4.3-h, R-4.3-i

**Decision** (2026-12-23): Reading 1. In SAML, an error because the IdP cannot satisfy or understand a request for an identifier of the profile must carry `NoAuthnContext` at the second level. Passive requests are in A-24. Source: the profile, §4.3; *Practitioner’s Guide for REFEDS Multi-Factor Authentication Profile v2.0*, V1.0, §4.

### A-11

**Top-level status code of the error**

§4.3 fixes only the second-level code. The examples in A.1.2 and A.1.3 (informative) show `Responder` at the top level.

1. Any top-level code allowed by [SAMLCore] conforms.
2. `Responder` is the expected value, as in the examples.

**Consequence**: Decides whether another top-level code with a correct second-level code conforms.

**Entries**: R-4.2.6-b, R-4.3-h, R-4.3-i

**Decision** (2026-12-23): Reading 1. The profile fixes only the second-level code. The suite checks only that the top-level code is not `Success`. Source: the profile, §4.3.

### A-12

**Response when the SP requested no strength**

§4.2.2 has no rule for a request without `<RequestedAuthnContext>`. §4.3 says a value MUST be used in assertions to signal the achieved strength. Appendix A.1.1 (informative) shows the IdP asserting what it performed, the Phishing-Resistant identifier included. For OpenID Connect, A.2.1 says the token “may or may not” contain the identifier.

1. §4.3 obliges the IdP to signal General or Phishing-Resistant MFA whenever it was performed.
2. §4.3 only says how to signal: the IdP may assert any other value.

**Consequence**: Under the first reading, a different value after MFA is a breach. Under the second, only §4.2.2.3 and §4.2.4 limit the response. This copy of the profile announces a request example in A.1.1 but contains none.

**Entries**: R-4.3-c, R-4.1-a, R-4.1-c

**Decision** (2026-12-23): Reading 2. If the SP requested no context, the profile does not oblige the IdP to signal the MFA performed. Any value conforms, as long as the IdP does not assert an identifier that is not true. *Recommendation of the guide, not a requirement*: assert the strength actually achieved. Source: the profile, §4.2.2 and §4.3; *Practitioner’s Guide for REFEDS Multi-Factor Authentication Profile v2.0*, V1.0, §2.1 (table) and §3.3, case 1.

### A-13

**Requests with several values, or with a Comparison other than exact**

§4.2.1 and §4.3 advise the SP against both with a SHOULD, so an SP may still send them. §4.2.2 defines the response only for a request for General MFA or for Phishing-Resistant MFA. The guidance in §4.3 expects “unpredictable behaviour or failures”.

1. The IdP’s response is outside the profile.
2. §4.2.2 applies to each identifier in the request. With both present, §4.2.2.1 and §4.2.2.2 call for different identifiers for the same Phishing-Resistant authentication.

**Consequence**: Decides whether any response to such a request can be judged.

**Entries**: R-4.2.2.1-a, R-4.2.2.1-b, R-4.2.2.1-c, R-4.2.2.2-a, R-4.2.1-a, R-4.2.1-b, R-4.3-d

**Decision** (2026-12-23): Several values: if the request carries both identifiers, the IdP may satisfy either, and either response conforms if it is true. Comparison other than exact: reading 1. The response is outside the profile, and the suite neither sends such a request nor judges it. Source: *Practitioner’s Guide for REFEDS Multi-Factor Authentication Profile v2.0*, V1.0, §3.2, for several values; the profile, §4.3, for Comparison.

### A-14

**Must an SP name one of the identifiers in every request?**

§4.2.1 says the SP SHOULD request one of them. §4.3 says one of the values MUST be used in SAML requests. Appendix A.1.1 (informative) shows an SP with no requirement that sends none.

1. §4.3 applies only when the SP signals a required strength.
2. §4.3 applies to every request made under the profile.

**Consequence**: Binds the SP, so it is out of scope for the suite. It decides whether the suite’s own SP follows the profile when it sends a request without a strength.

**Entries**: R-4.2.1-a, R-4.3-b

**Decision** (2026-12-23): Reading 1. An SP may send a request without a strength: whether to ask for one is the SHOULD of §4.2.1. If the SP does signal a required strength, the MUST of §4.3 applies to the value. Still out of scope for the suite. Source: *Practitioner’s Guide for REFEDS Multi-Factor Authentication Profile v2.0*, V1.0, §3.1; the profile, §4.2.1 and §4.3.

### A-15

**“MUST assert” against “MUST only assert”**

In §4.2.2.1, the bullet on Phishing-Resistant MFA says “only”. The bullet on General MFA and §4.2.2.2 do not.

1. The difference is deliberate: in those two cases the IdP may assert other values as well.
2. “Only” just rules out the Phishing-Resistant identifier: in every case the IdP asserts the requested value and nothing else.

**Consequence**: Decides whether an additional value conforms. Appendix A (informative) says the context returned “must match the one requested”.

**Entries**: R-4.2.2.1-a, R-4.2.2.1-c, R-4.2.2.2-a

**Decision** (2026-12-23): Reading 2: no additional values. If the SP requests only General MFA, the IdP asserts only that identifier, even if it performed Phishing-Resistant MFA. Asserting the Phishing-Resistant identifier is a breach unless the SP requested it or sent a request without a context. Source: *Practitioner’s Guide for REFEDS Multi-Factor Authentication Profile v2.0*, V1.0, §2.1.

### A-16

**§3.3 as a condition of MFA**

§3.4 and §3.5 require that “the requirements” of §3.3 are met, but §3.3 has none: it points to §4.2.4, where all but one are SHOULD or SHOULD NOT.

1. Only the MUST of §4.2.4.1 counts: the event qualifies if a time is set.
2. All of §4.2.4 counts: a wrong time means that the event does not qualify as MFA.
3. §3.3 adds no condition.

**Consequence**: Under the second reading, departing from a SHOULD on time makes the asserted identifier false.

**Entries**: R-3.4-a, R-3.5-c, R-4.2.4.1-a, R-4.2.4.2-a

**Decision** (2026-12-23): Reading 1. The requirements of §3.3 are those of §4.2.4, each with its own level. The MUST of §4.2.4.1 is a condition; departing from a SHOULD on time does not make the identifier false. Source: the profile, §3.3 (refers to §4.2.4) and §2 (refers to RFC 2119 for the levels).

### A-17

**Enrolling a factor with a single factor**

§3.2 allows “Initial enrolment of one or more additional factors” with one factor. It then requires independence (“Subsequently”) in the processes to “add” factors. It does not say when “initial” ends, or whether the authentication in which the enrolment happens counts as MFA.

1. A user who enrols a second factor during the request and then uses it has completed General MFA.
2. That authentication rests on a single factor: only later ones qualify.

**Consequence**: Decides whether the IdP may assert an identifier straight after enrolment. It also leaves open whether a second additional factor can be enrolled later with one factor.

**Entries**: R-3.2-a, R-3.2-c, R-3.2-d, R-4.2.2.1-a

**Decision** (2026-12-23): Reading 1. A user who enrols their first additional factor during the request and uses it has completed General MFA: §3.2 allows that enrolment with a single factor, and the two factors used meet §3.1. “Initial” means the first enrolment; adding, replacing or recovering factors later requires independence. Source: the profile, §3.1 and §3.2.

**Note** (not part of the decision): someone who has only the password could enrol a factor of their own, which is in tension with R-3.2-d. §3.2 expressly allows the enrolment; mitigating the risk is left to the manual check.

### A-18

**Strength of normative sentences without a keyword**

Sections 3 and 4 are normative, and §3 adds “unless noted otherwise”. Some of their sentences have no keyword: the paragraphs marked “Guidance” (§3.2, §4.3), “disqualifies” (§4.2.4), “are encouraged to” (§4.3) and “is signalled by means of” (§4.3, §4.4).

1. They bind as part of a normative section.
2. They explain the clause next to them and take its level, or have none.

**Consequence**: “Disqualifies” is either a prohibition or part of a SHOULD. The examples in the §3.2 guidance are either forbidden cases or illustrations.

**Entries**: R-4.1-b, R-4.1-d, R-4.2.4-b, R-4.3-e, R-4.3-f, R-4.3-g, R-4.4-e, R-4.4-f

**Decision** (2026-12-23): Reading 2. A sentence without a keyword takes the level of the clause it explains, or has none. “Guidance” illustrates, and “are encouraged to” is a recommendation. “Disqualifies” explains the SHOULD before it (R-4.2.4-a): it is a SHOULD and binds the IdP. Two exceptions are binding because they define terms of the profile: “is signalled by means of” (§4.3, §4.4), which defines the binding, and “This identifier represents authentication performed in accordance with…” (§4.1), which defines what each identifier means. Asserting an identifier that is not true is therefore a breach of the profile. Source: the profile, §2 (levels as in RFC 2119).

### A-19

**Must a conformant IdP support Phishing-Resistant MFA?**

§4 applies “to all conformant” IdPs, but no clause says whether an IdP may support General MFA only. §4.3 provides a response for an identifier that the IdP does not understand.

1. No. An IdP that answers every Phishing-Resistant request with the error conforms.
2. Yes. The error is for users or situations, not for a whole deployment.

**Consequence**: Decides whether the requirements that need Phishing-Resistant MFA are not applicable or not met on such an IdP.

**Entries**: R-4.2.2.2-a, R-4.2.2.2-b, R-4.2.3.1-a, R-4.3-i

**Decision** (2026-12-23): Reading 1: no. A conformant IdP need not support Phishing-Resistant MFA, or even MFA. It has to answer the requests with the identifier or with the error. Entries that need General or Phishing-Resistant MFA to have been performed are *not applicable* to an IdP that does not offer it. Its error response to such a request is still checked (R-4.2.2.1-d, R-4.2.2.2-b, R-4.3-h, R-4.3-i). R-4.3-i stays: §4.3 of the profile requires the same second-level code whether the IdP does not understand the request or cannot satisfy it, so a conformant IdP may be in either case and the suite need not tell them apart. Source: *Practitioner’s Guide for REFEDS Multi-Factor Authentication Profile v2.0*, V1.0, §2.1, note.

### A-20

**Form of the values in the SAML examples**

The response examples in Appendix A.1 have line breaks around the identifier, and their `<AuthnStatement>` has no `AuthnInstant`, which §4.2.4.1 requires. The appendix says the examples are elided and not compliant.

1. Both are effects of the layout: the value has to be the exact identifier.
2. Surrounding white space is tolerated, as in the examples.

**Consequence**: Decides how strictly the identifier is compared. The missing `AuthnInstant` does not weaken §4.2.4.1.

**Entries**: R-4.1-a, R-4.1-c, R-4.2.4.1-a

**Decision** (2026-12-23): Reading 1. The value is the exact identifier; the white space in the examples is layout. Source: the profile, Appendix A, which says that its examples are elided and not compliant.

### A-21

**OpenID Connect: spelling of the error**

§4.4 and the example in A.2.2 use `unmet_authentication_requirements`. The example in A.2.3 uses `unmet_authentication_requirement`.

1. The example has a typo and §4.4 prevails.
2. Both spellings are accepted.

**Consequence**: Out of scope for the suite.

**Entries**: R-4.4-g, R-4.4-h

**Decision** (2026-12-23): Reading 1. §4.4, which is normative, prevails over the example. Still out of scope. Source: the profile, §4.4.

### A-22

**OpenID Connect: is the RP bound to the claims parameter?**

§4.4 says the OP MUST support the `claims` parameter “in conjunction with an RP requesting the acr claim with the essential flag set to true”. It describes `acr_values` without forbidding it.

1. Only the OP is bound: the RP may use either mechanism.
2. Interoperability also requires the RP to use `claims` with `essential`.

**Consequence**: Out of scope for the suite.

**Entries**: R-4.4-b, R-4.4-d

**Decision** (2026-12-23): Reading 1. On the `claims` parameter, the text binds only the OP. Still out of scope. Source: the profile, §4.4.

### A-23

**Requests that mix an identifier of the profile with another value**

§4.2.1 says the SP SHOULD request exactly one of the two strengths “and no other authentication context values”, so an SP may still send both kinds together. §4.2.2.1 and §4.2.2.2 apply “If the SP/RP requests” General or Phishing-Resistant MFA, and do not mention a request that also carries another value.

1. §4.2.2 applies, because the SP did request MFA. If the IdP does not perform it, it must return the error; answering with the other value is a breach.
2. The IdP may satisfy any of the requested values, as A-13 decides for the two identifiers. Answering with the other value conforms.
3. The response is outside the profile and is not judged, as A-13 decides for a Comparison other than exact.

**Consequence**: Decides the result when the IdP performs a single factor and answers with the other value that the SP requested.

**Entries**: R-4.2.1-b, R-4.2.2.1-d, R-4.2.2.2-b, R-4.2.6-a

**Decision** (2026-12-23): The suite never sends such a request, so it is not judged. Source: criterion 4.

### A-24

**Error for a passive request that would need interaction**

§4.3 requires `NoAuthnContext` when the IdP signals “a failure to understand or satisfy a request for context classes defined in this Profile”. The profile does not mention passive requests.

1. The IdP failed to satisfy the request for the strength: the error must carry `NoAuthnContext`.
2. The cause is the lack of interaction, not the strength: §4.3 does not apply.

**Consequence**: Decides whether an error with another second-level code conforms.

**Entries**: R-4.2.6-c, R-4.3-h

**Decision** (2026-12-23): The suite sends no `IsPassive` requests, so it is not judged. Source: criterion 4.

### A-25

**Do §4.2.4 and §4.2.5 govern exchanges without an identifier of the profile?**

The paragraphs of §4.2.4 without a number and §4.2.5 speak of “an IdP” in general. Only the numbered rules of §4.2.4 are limited to “when asserting General MFA or Phishing-Resistant MFA”.

1. They govern every exchange of a conformant IdP.
2. They govern only exchanges in which an identifier is requested or asserted, because the profile is about signalling MFA.

**Consequence**: Decides whether the time and the forced authentication are judged when no identifier is involved.

**Entries**: R-4.2.4-a, R-4.2.4-b, R-4.2.5-a, R-4.2.5-b, R-4.2.5-c

**Decision** (2026-12-23): The suite checks R-4.2.4-a, R-4.2.4-b and R-4.2.5-a to R-4.2.5-c only in exchanges where an identifier of the profile is requested or asserted. In the rest, the behaviour is not judged. Source: criterion 4.

### A-26

**“Immediately” in forced authentication**

§4.2.5 says the IdP SHOULD “immediately authenticate the user”. It does not define “immediately”.

1. Before anything else: no other page or step comes first.
2. In the same exchange, without relying on the existing session: other steps may come first.

**Consequence**: Decides whether an IdP that shows other pages first departs from the recommendation.

**Entries**: R-4.2.5-a

**Decision** (2026-12-23): How soon the IdP authenticates the user is not judged; it is recorded for information. Source: criterion 4.

### A-27

**“Current session” and “SSO session”**

§3.1 and §4.2.4.2 speak of the “current session”, and §4.2.4 of “an SSO session”. Neither is defined, nor when a session starts or ends.

1. They are the same thing: the session of the user at the IdP.
2. The current session is narrower: for example, it starts again with each new authentication.

**Consequence**: It changes which factors count for MFA and which time is the earliest. A-1 and A-3 depend on it.

**Entries**: R-3.1-a, R-4.2.4-a, R-4.2.4.2-a

**Decision** (2026-12-23): The suite treats them as the same thing. Behaviour that depends on telling them apart is not judged; it is recorded for information. Source: criterion 4.

### A-28

**Unsolicited responses**

§4.2.2.1 and §4.2.2.2 depend on what the SP requested. §4.2.2.3 and §4.2.4.1 apply whenever the IdP asserts an identifier. The profile does not mention responses that the IdP sends without a request.

1. The rules on assertions apply to them, and those on requests do not.
2. They are outside the profile, which is about requests and their responses.

**Consequence**: Decides whether an identifier in an unsolicited response can be judged.

**Entries**: R-4.2.2.3-a, R-4.2.4.1-a, R-4.3-c

**Decision** (2026-12-23): The suite does not trigger unsolicited responses, so they are not judged. Source: criterion 4.

### A-29

**A phishing-resistant authenticator used alone: one factor or two?**

§3.5 defines a phishing-resistant factor, and an event as Phishing-Resistant MFA only if it also meets §3.1, which needs two types of factors. The profile does not say what an authenticator used alone counts as.

1. It is always two factors.
2. It is what the user has, and a second factor only if it also asks for something the user knows or is: a PIN, a fingerprint or a face.

**Consequence**: Decides whether an IdP that asserts either identifier after a touch of a security key conforms.

**Entries**: R-3.1-a, R-3.5-c, R-4.1-d, R-4.2.2.1-d, R-4.2.2.2-a, R-4.2.2.2-b

**Decision** (2026-12-23): Reading 2. Without a PIN, fingerprint or face, and without a password, it is a single factor: neither identifier may be asserted, and an error is right. The operator says how it was used. With only a second factor besides it, both may be something the user has, so the strength is not known. Source: criterion 1, §3.1 and §3.5.

## Keyword check

RFC 2119 keywords in capitals in sections 3 and 4. “MUST” does not count “MUST NOT”, and so on.

| Keyword | Occurrences |
|---|---|
| MUST | 17 |
| MUST NOT | 2 |
| REQUIRED | 0 |
| SHALL | 0 |
| SHALL NOT | 0 |
| SHOULD | 11 |
| SHOULD NOT | 1 |
| RECOMMENDED | 0 |
| MAY | 2 |
| OPTIONAL | 0 |
| **Total** | **33** |

Each occurrence, with its line in the copy of the profile. An entry listed as *context* quotes the sentence but takes
its level from elsewhere.

| # | Keyword | Section | Line | Entries |
|---|---|---|---|---|
| 1 | MUST | 3.1 | 124 | R-3.1-a |
| 2 | MAY | 3.2 | 133 | R-3.2-a |
| 3 | MUST | 3.2 | 133 | R-3.2-b, R-3.2-c |
| 4 | MUST | 3.2 | 135 | R-3.2-d |
| 5 | MUST | 3.5 | 151 | R-3.5-a |
| 6 | MUST NOT | 3.5 | 152 | R-3.5-b |
| 7 | SHOULD | 4.2.1 | 182 | R-4.2.1-a, R-4.2.1-b |
| 8 | SHOULD | 4.2.1 | 184 | R-4.2.1-c |
| 9 | SHOULD | 4.2.1 | 184 | R-4.2.1-d |
| 10 | MUST | 4.2.2.1 | 192 | R-4.2.2.1-a |
| 11 | MUST | 4.2.2.1 | 193 | R-4.2.2.1-b, R-4.2.2.1-c |
| 12 | MUST | 4.2.2.1 | 194 | R-4.2.2.1-d |
| 13 | MUST | 4.2.2.2 | 198 | R-4.2.2.2-a |
| 14 | MUST | 4.2.2.2 | 199 | R-4.2.2.2-b |
| 15 | MUST NOT | 4.2.2.3 | 201 | R-4.2.2.3-a |
| 16 | MUST | 4.2.3.1 | 205 | R-4.2.3.1-a |
| 17 | MAY | 4.2.3.2 | 207 | R-4.2.3.2-a (context: R-4.2.3.2-b, R-4.2.3.2-c) |
| 18 | SHOULD | 4.2.4 | 213 | R-4.2.4-a |
| 19 | SHOULD | 4.2.4 | 215 | R-4.2.4-c |
| 20 | MUST | 4.2.4.1 | 219 | R-4.2.4.1-a |
| 21 | SHOULD | 4.2.4.2 | 221 | R-4.2.4.2-a |
| 22 | SHOULD | 4.2.4.3 | 223 | R-4.2.4.3-a |
| 23 | SHOULD NOT | 4.2.4.4 | 225 | R-4.2.4.4-a |
| 24 | SHOULD | 4.2.5 | 229 | R-4.2.5-a, R-4.2.5-b, R-4.2.5-c |
| 25 | SHOULD | 4.2.6 | 233 | R-4.2.6-a |
| 26 | MUST | 4.2.6 | 235 | R-4.2.6-b |
| 27 | SHOULD | 4.2.6 | 235 | R-4.2.6-c |
| 28 | MUST | 4.3 | 241 | R-4.3-b, R-4.3-c |
| 29 | SHOULD | 4.3 | 243 | R-4.3-d |
| 30 | MUST | 4.3 | 253 | R-4.3-h, R-4.3-i |
| 31 | MUST | 4.4 | 261 | R-4.4-b, R-4.4-c |
| 32 | MUST | 4.4 | 270 | R-4.4-d |
| 33 | MUST | 4.4 | 276 | R-4.4-g, R-4.4-h, R-4.4-i |

These 16 entries have no keyword of their own: R-3.4-a, R-3.5-c, R-4.1-a, R-4.1-b, R-4.1-c, R-4.1-d, R-4.2.3.2-b, R-4.2.3.2-c, R-4.2.4-b, R-4.3-a, R-4.3-e, R-4.3-f, R-4.3-g, R-4.4-a, R-4.4-e, R-4.4-f.
