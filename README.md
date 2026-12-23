# refeds-mfa-conformance

A conformance test suite for SAML identity providers that implement the
[REFEDS MFA Profile v2.0](https://refeds.org/profile/mfa).

> **Status: early work.** No scenario is implemented yet. The first step is the catalogue
> of requirements.

## Why

The profile says what an identity provider (IdP) must answer when a service provider (SP)
asks for multi-factor authentication, but there is no official way to check an
implementation against version 2.0.

## How it works

The suite is a test SP. It knows nothing about the IdP under test: it only speaks SAML.

1. Each scenario covers one requirement of the profile. It has an instruction for the
   tester ("sign in with the password only"), the request the SP sends and the answer it
   expects.
2. The tester opens the scenario. The SP sends the request to the IdP, and the tester
   authenticates as the instruction says, by hand or with a script.
3. The SP checks the answer of the IdP: the authentication context, the time of
   authentication and the status codes.
4. The report gives one result per requirement: met, not met, not applicable or manual.

The suite cannot see how the user authenticated. It trusts the tester to follow the
instruction of each scenario.

## Scope

- The requirements of the profile that bind a SAML IdP and that an SP can observe.
- Requirements that cannot be observed from outside, such as the independence of the
  factors (§3.2), are listed for a manual check and never reported as met.
- Out of scope: the requirements for SPs (§4.2.1) and the OpenID Connect binding (§4.4).

A passed run shows that the IdP answered every scenario as the profile requires. It is
not a certification, and REFEDS does not endorse this suite.

## Repository

| Path | Content |
|---|---|
| `spec/` | A copy of the profile, the text the suite is checked against |

## Licence

Copyright (c) 2026 Universidad de Córdoba (InformaticaUCO). Licensed under the
[EUPL-1.2](LICENSE).

The copy of the profile in `spec/` is © REFEDS and licensed under
[CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/).
