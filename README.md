# refeds-mfa-conformance

A conformance test suite for SAML identity providers that implement the
[REFEDS MFA Profile v2.0](https://refeds.org/profile/mfa).

> **Status: early work.** All the scenarios are implemented and tested against a fake IdP.
> They have not been run against a real one yet.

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
4. The report gives one result per requirement, with the messages behind it.

The suite cannot see how the user authenticated. It trusts the tester to follow the
instruction of each scenario.

## Scope

- The requirements of the profile that bind a SAML IdP and that an SP can observe.
- Requirements that cannot be observed from outside, such as the independence of the
  factors (§3.2), are listed for a manual check and never reported as met.
- Out of scope: the requirements for SPs (§4.2.1) and the OpenID Connect binding (§4.4).

A passed run shows that the IdP answered every scenario as the profile requires. It is
not a certification, and REFEDS does not endorse this suite.

## Run it

You need Go 1.27.5 or later. The suite automates no page of the IdP.

```sh
go build ./cmd/refeds-mfa-conformance
cp config.example.json config.json   # and edit it
./refeds-mfa-conformance -config config.json
```

1. Register the SP at the IdP with `<base_url>/saml/metadata`. The first run makes its key and
   certificate, `sp-key.pem` and `sp-cert.pem`.
2. Open `base_url` in one browser and use another, or a private window, as the browser of the
   user. Each scenario says what to do there and gives the address to open.
3. After each exchange, answer what the IdP asked for. The suite cannot see it, and without
   the answer nothing is judged.
   If a response is refused, the exchange goes on waiting for a valid one. Each exchange sends
   its request only once: if the login is lost, restart the exchange in the page of the scenario.
4. Stop the suite with Ctrl+C. It writes `report.html` and `report.json` in `report_dir`.

The run is kept only in memory: stopping the suite ends it.

### Configuration

| Field | Meaning | Default |
|---|---|---|
| `base_url` | Address of the suite as the browser of the user sees it, without a path | Required |
| `idp_metadata` | File or `https` URL. Its signature is not checked | Required |
| `idp_entity_id` | Which IdP, if the metadata has several | |
| `listen` | Address and port to listen on | `127.0.0.1:8080` |
| `entity_id` | Entity ID of the SP | `<base_url>/saml/metadata` |
| `key_file`, `certificate_file` | RSA key and certificate of the SP, in PEM. Made if neither exists | `sp-key.pem`, `sp-cert.pem` |
| `sign_requests` | Sign the requests even if the metadata of the IdP does not ask for it | `false` |
| `declarations` | What the IdP offers and what the test users can do | All `false` |
| `clock_tolerance` | Difference allowed between the clocks. Some scenarios wait twice this time plus 10 s | `60s` |
| `report_dir` | Where to write the report | `report` |

The declarations decide which scenarios are available and which requirements are not applicable:

| | The operator declares that |
|---|---|
| `D-1` | the IdP offers General MFA |
| `D-2` | the IdP offers Phishing-Resistant MFA |
| `D-3` | the IdP can remember a device and skip the second factor on it |
| `D-4` | user G can complete General MFA without a phishing-resistant factor |
| `D-5` | user P has a phishing-resistant authenticator and can complete Phishing-Resistant MFA |
| `D-6` | user P can also complete General MFA without that authenticator |

> **Do not expose the suite to the internet.** It has no access control, and its pages and
> reports hold whatever the IdP says about the test users. The IdP never connects to it: only
> the browser does, so `localhost` is enough. The suite refuses to listen on any other address
> without `-allow-remote`.

## Read the report

| Outcome | Meaning |
|---|---|
| Met | No breach was found. If the requirement is only partly observable, that is all it says |
| Not met | Breach of a MUST or MUST NOT |
| Departs from a recommendation | Failure in a SHOULD or SHOULD NOT |
| Conforms under the permissive reading of A-1 | General MFA was asserted with the second factor skipped on a remembered device. [A-1](docs/requirements.md#a-1) explains why this is debatable |
| Not applicable | The declarations rule it out |
| Manual | An SP cannot see it: check it by other means |
| Recorded | For information |
| *Not judged* | No verdict yet, with the reason. It is never a pass |

If several scenarios settle a requirement, the worst result counts. If a scenario is repeated,
only the last attempt counts, and the report says how many there were.

Many IdPs do not sign their errors. An unsigned one is judged if it names the IdP and the request
it answers, and the report marks its verdicts with “unsigned message”: nothing proves that the
IdP sent it.

The exit code is 1 if something is not met, 2 if the suite could not run and 0 otherwise, even
if there are requirements not judged. The JSON report has the same in `has_not_met` and
`summary`.

## Automate it

Everything in the pages is also in a JSON API, so that another project can drive the login pages
of its IdP with its own browser automation.

| Request | Use |
|---|---|
| `GET /api/scenarios` | List the scenarios, with the declarations each one lacks |
| `POST /api/scenarios/{id}/attempts` | Start a scenario. Returns its exchanges |
| `GET /api/exchanges/{id}` | State: `not started`, `waiting`, `received`, `refused` (still waiting for a valid response) or `abandoned` |
| `POST /api/exchanges/{id}/answers` | Answer the questions |
| `POST /api/exchanges/{id}/restart` | Forget the request of an exchange that is still waiting |
| `GET /api/report` | The report so far |

For each exchange, in order:

1. If it has `not_before`, wait until then.
2. Open `start_url` in the automated browser. Use a new browser profile for each scenario and
   the same one for all its exchanges. S-18 and S-19 need a profile in which the device was
   remembered before.
3. Complete the factors in `complete` if the IdP asks for them, and decline any other. If there
   is `pause_seconds`, wait that long between the two factors.
4. Send the answers:

   ```json
   {"asked": ["password", "second-factor"], "completed": ["password"]}
   ```

   The factors are `password`, `second-factor` and `phishing-resistant`; `"asked": []` means that
   the IdP asked for nothing. If no response arrived, add `"still_trying": false` and
   `"way_out"`, which says if the user had any way forward or back.

Stop the suite with SIGTERM to get the report files and the exit code.

## Docker

```sh
docker build -t refeds-mfa-conformance .
docker run --rm --user "$(id -u):$(id -g)" -p 127.0.0.1:8080:8080 -v "$PWD/data:/data" refeds-mfa-conformance
```

`data/` holds `config.json`, with `listen` set to `0.0.0.0:8080`. The image runs with
`-allow-remote`, so publish the port only on `127.0.0.1`.

## Development

```sh
go vet ./... && go test -race ./... && golangci-lint run
```

- The IDs in the code are those of `docs/`. A test fails if they drift apart or if a requirement
  in scope has no scenario.
- `internal/fakeidp` is an IdP for the tests that breaches the profile on demand. A test fails if
  some check has no breach that proves it works.
- The signature is checked against the keys of the metadata, so a renewed certificate of the same
  key is accepted.
- Signatures are always checked. The suite reads what they cover instead of what the SAML
  library returns, because the library [hides part of it](docs/library-check.md).

## Repository

| Path | Content |
|---|---|
| `cmd/`, `internal/` | The suite |
| `docs/requirements.md` | The catalogue of requirements, with the decisions on ambiguous points |
| `docs/scenarios.md` | The scenarios and how each answer is judged |
| `docs/library-check.md` | What the SAML library does and does not show |
| `spec/` | A copy of the profile, the text the suite is checked against |

## Licence

Copyright (c) 2026 Universidad de Córdoba (InformaticaUCO). Licensed under the
[EUPL-1.2](LICENSE).

The copy of the profile in `spec/` is © REFEDS and licensed under
[CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/).
