# Security policy

## Supported versions

There are no releases yet. Only the latest commit of `main` gets security fixes.

## Report a vulnerability

Do not open a public issue. Use
[Report a vulnerability](https://github.com/InformaticaUCO/refeds-mfa-conformance/security/advisories/new)
and include the commit, the steps to reproduce it and its impact.

Remove personal data, keys and real SAML messages first: the reports of the suite, and the files in
`runs/`, hold what the IdP says about the test users and the notes of the operator.

## Scope

- In scope: for example, accepting a forged or replayed response, leaking the key of the SP, or a
  page of the suite that runs content sent by the IdP.
- Known and documented in the [README](README.md): the suite has no access control and does not check
  the signature of the IdP metadata. Do not expose it to the internet.
- The web can change the configuration, but not the paths, addresses or key of the SP, and nothing at all with
  `-allow-remote`. A way around that, from another site or from the web itself, is in scope.
- Also known: whoever can open the web without `-allow-remote`, such as another user of the same machine, can
  change the IdP and make the suite fetch any `https` or loopback address. Errors do not show what was fetched.
- Also known: the saved reports in `runs/` are not encrypted. Only the file permissions (`0600`)
  protect them.
- A vulnerability in an IdP that the suite helped to find: report it to the vendor or operator of that
  IdP, not here.
