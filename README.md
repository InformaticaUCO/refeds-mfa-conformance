# refeds-mfa-conformance

A conformance test suite for SAML identity providers that implement the
[REFEDS MFA Profile v2.0](https://refeds.org/profile/mfa).

> **Status: early work.** All the scenarios are implemented and tested against a fake IdP.
> Most have also run against one real IdP. Signed requests and encrypted assertions have not.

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
  factors (§3.2), are questions for the operator (see [Manual checks](#manual-checks)) and never reported as met.
- Out of scope: the requirements for SPs (§4.2.1) and the OpenID Connect binding (§4.4).

A passed run shows that the IdP answered every scenario as the profile requires. It is
not a certification, and REFEDS does not endorse this suite.

## Run it

You need Go 1.27.5 or later. The suite automates no page of the IdP.

```sh
go build ./cmd/refeds-mfa-conformance
./refeds-mfa-conformance
```

1. Open <http://localhost:8642>. The first time, it asks for what it needs: it gives the metadata of the
   SP to register at the IdP, and takes the metadata of the IdP, what can be tested and a few options.
   It saves them in `config.json`, in the current directory. Change them later in “Configuration”.
2. In the home page, choose “New report”, or “Continue” in a saved one. Use another
   browser, or a private window, as the browser of the user. Each scenario says what to do there and
   gives the address to open, with a button to copy it. A single browser also works, with “Open here”, but mind the
   session and cookies of the IdP that it may have: most scenarios need a browser without them.
3. The home page shows the progress and the next scenario. The page of a scenario shows only what is
   due: start, open the address, wait, or answer what the IdP asked for. The suite cannot see that,
   and without the answer nothing is judged. Earlier answers can be corrected.
   The pages change by themselves when something happens, and say so if they lose the connection. They
   never change a form that you are filling in. Without JavaScript, reload them.
   If a response is refused, the exchange goes on waiting for a valid one. Each exchange sends
   its request only once: if the login is lost, restart the exchange in the page of the scenario. If the
   user had completed something in it, start the scenario again with a fresh browser instead: the IdP may
   not ask for it again, and then a restarted exchange is not judged.
4. Stop the suite with Ctrl+C. It writes `report.html` and `report.json` of the open report in
   `report_dir`. If none is open, it writes nothing. The home page also has both files to download,
   without stopping.

### Saved reports

Every change is saved at once in `runs/`, next to the configuration file, with one file per report.
Stop the suite whenever you want and continue later, even in the middle of a login: if the response
arrives before you continue its report, continue it and reload that page.

- Only one suite at a time can use a directory: a second one refuses to start, with exit code 2. The lock of
  the first ends with it, even if it is killed. To run two, put each configuration in its own directory.
  On Windows, and on file systems without locks, there is only a warning at the start: do not start two.
- A new report deletes no other. To delete one, delete its file while it is not open.
- If a change cannot be saved, it is not made, and no request is sent to the IdP.
- Each report keeps its own configuration: the IdP with its metadata, the declarations, the clock
  tolerance and whether the requests are signed. A new report starts from the last one saved, and a report
  that continues uses its own, even if the last one is for another IdP.
- A change in “Configuration” also applies to the open report, which is judged again. If the last attempt at
  a scenario does not fit the new declarations or tolerance, because its requests or waits would be others,
  it stays in the file but does not count, and the pages say so and ask to repeat the scenario. If it had
  something “not met”, the report has a warning, and `left_out_not_met` in the JSON of the scenario, although
  `has_not_met` and the exit code no longer count it.
- A report never changes its IdP. If you configure another one, the open report closes. It can continue later.
- A report cannot continue if the entity ID of the SP or the address that receives the responses changed,
  or if its file is damaged or has a later version. The home page says why, and the file is left as it is.
- The answers of an older report may lack whether the authenticator asked for a PIN, fingerprint or face, or where the
  pause of S-09 was. What depends on that is not judged until you answer in the page of the scenario. There is no need to repeat it.
- The files of earlier versions open, and are saved in the current format at the first change. After that, an earlier version of the suite
  refuses them, because it would lose the answers to the manual checks.
- The files of the first version have no metadata, so they continue only while their IdP is the configured one.

> The files hold personal data of the test users and whole SAML messages. Only their owner can read
> them, but they are not encrypted. Do not publish them, and delete them when you no longer need them.

What the SP supports:

- Requests by HTTP-Redirect or HTTP-POST, and responses by HTTP-POST. Not HTTP-Artifact.
- Signed requests (RSA-SHA256), if `sign_requests` is set or the metadata of the IdP asks for them.
- Encrypted assertions, with the RSA key of the SP.

The metadata always publishes the key for both uses, signing and encryption.

### Configuration

The web edits `idp_metadata`, `idp_entity_id`, `sign_requests`, `declarations` and `clock_tolerance`, and
applies them without a restart. It checks everything before it writes, and keeps the other fields. A file
that you upload goes to `idp-metadata-uploaded.xml`, next to the configuration.

The other fields can only be changed in the file, because a page that changed them could write anywhere on
the machine or break the registration of the SP. Restart the suite after editing it.

With `-allow-remote`, the web cannot change the configuration at all, and the file has to name the metadata
of the IdP.

To use another file, or none of the web, start from the example:

```sh
cp config.example.json config.json   # and edit it
./refeds-mfa-conformance -config config.json
./refeds-mfa-conformance -config config.json -metadata > sp-metadata.xml
```

The last command prints the metadata of the SP, and makes its key and certificate if there are none. A file
named with `-config` has to exist, so that a mistyped path is not taken for a first start.

| Field | Meaning | Default |
|---|---|---|
| `base_url` | Address of the suite as the browser of the user sees it, without a path | Required in the file. `http://localhost:8642` without one |
| `idp_metadata` | File or `https` URL. Its signature is not checked | Without it, the web asks for it |
| `idp_entity_id` | Which IdP, if the metadata has several | |
| `listen` | Address and port to listen on | `127.0.0.1:8642` |
| `entity_id` | Entity ID of the SP | `<base_url>/saml/metadata` |
| `key_file`, `certificate_file` | RSA key and certificate of the SP, in PEM. Made if neither exists | `sp-key.pem`, `sp-cert.pem` |
| `sign_requests` | Sign the requests even if the metadata of the IdP does not ask for it | `false` |
| `declarations` | What the IdP offers and what the test users can do | All `false` |
| `clock_tolerance` | Difference allowed between the clocks, of 24 h at most. Some scenarios wait twice this time plus 10 s | `60s` |
| `report_dir` | Where to write the report | `report` |

The entity ID and the address that receives the responses, `<base_url>/saml/acs`, come from
`base_url`, port included. If you change it, register the SP again.

The declarations decide which scenarios are available and which requirements are not applicable:

| | The operator declares that |
|---|---|
| `D-1` | the IdP offers General MFA |
| `D-2` | the IdP offers Phishing-Resistant MFA |
| `D-3` | the IdP skips the second factor on a remembered device when General MFA is requested. Not if it remembers devices but asks anyway |
| `D-4` | user G can complete General MFA without a phishing-resistant factor, enrolling the second factor if needed |
| `D-5` | user P has a phishing-resistant authenticator and can complete Phishing-Resistant MFA |
| `D-6` | user P can also complete General MFA without that authenticator |

> **Do not expose the suite to the internet.** It has no access control, and its pages and
> reports hold whatever the IdP says about the test users. The IdP never connects to it: only
> the browser does, so `localhost` is enough. The suite refuses to listen on any other address
> without `-allow-remote`.

## Read the report

`report.html` is a single file that opens without a network. It has five tabs:

| Tab | Content |
|---|---|
| Summary | The overall state, what the operator declared that needs attention, the problems found, the most serious first, and what is still to be judged and how |
| Requirements | The result of each requirement, with the scenarios behind it |
| Scenarios | What each one tests, what happened and the messages as they were received |
| Manual checks | What an SP cannot see, with the answers of the operator |
| Settings | The declarations and the clock tolerance |

A problem groups the results with the same cause, so one problem may affect several requirements. Open
it to see what was requested, what the user did, what the IdP answered and what it must or should do.

The tab and the filters are kept in the address. Without JavaScript the tabs are sections of one
page, without filters. Printing includes everything, also what is filtered out.

Every page is light. Choose dark, or the theme of the system, at the top: the browser remembers it.
Printing is always light.

| Status | Meaning |
|---|---|
| Not met | The IdP breaks an obligation of the profile (MUST or MUST NOT). Fix it and repeat the scenarios |
| Recommendation not followed | Allowed, but the profile advises against it (SHOULD or SHOULD NOT). In the JSON, `departs from a recommendation` |
| Not judged | No result yet, with the reason. It is never a pass |
| Met | Tested, and nothing against it was seen. If the requirement is only partly observable, that is all it says |
| For information | A fact, neither good nor bad. In the JSON, `recorded` |
| Not applicable | The IdP or the test users lack it, according to the declarations. Manual checks can be so too |
| Manual | The suite cannot see it: see [Manual checks](#manual-checks) |

If several scenarios settle a requirement, the worst result counts. If a scenario is repeated,
only the last attempt counts, and the report says how many there were.

Many IdPs do not sign their errors. An unsigned one is judged if it names the IdP and the request
it answers, and the report marks its verdicts with “unsigned message”: nothing proves that the
IdP sent it.

The exit code is 1 if something is not met in the open report, 2 if the suite could not run and 0
otherwise, even if there are requirements not judged or no report is open. The JSON report has the same in `has_not_met` and
`summary`.

### Manual checks

The report has 13 questions about what an SP cannot see, or 10 without Phishing-Resistant MFA and none without MFA. Each one says
how to check it, with an example of “yes” and one of “no”. Answer them in the “Manual checks” tab of the report, while the suite runs:
yes, no or do not know, with a note, which “no” requires. An answer can be changed or cleared, and is saved with the report. The files
that the suite writes show the answers, read-only.

- “Yes” means that the requirement is met. Only in R-3.2-a is either answer fine.
- The answers are what the operator declares. They have their own colours and count, and change no result, nor the exit code.
- A “no” to an obligation is shown at the top of the summary. A “no” to a recommendation is only mentioned there.
- If a scenario shows that a “yes” is wrong, the report says so next to it.
- R-3.4-a and R-3.5-c are not asked: they follow from other answers and from R-4.2.4.1-a. They are “yes” only if all of those are and
  the scenarios contradict none. A “no” in any of those of R-3.4-a makes it “no”; R-3.5-c is “no” only if R-3.5-a or R-3.5-b is, because
  the failure in R-3.4-a may be in a way in that is not taken for phishing-resistant. Otherwise they stay open.
- An answer to something that no longer applies is kept in the saved report, but not shown.

> Do not write names of people in the notes, or details that you would not share with the report.

## Automate it

Everything in the pages is also in a JSON API, so that another project can drive the login pages
of its IdP with its own browser automation.

No report is open when the suite starts. The first attempt makes a new one, so an automated run always
starts clean unless it continues a saved report.

| Request | Use |
|---|---|
| `GET /api/reports` | List the saved reports, the newest first: `id`, `idp`, `created`, `updated`, `done` of `scenarios`, `open` and, if it cannot continue, `problem` |
| `POST /api/reports` | Make a new report and open it |
| `POST /api/reports/{id}/continue` | Open a saved report. 409 if it cannot continue |
| `GET /api/configuration` | The configuration of the open report or, if none is open, that of new ones. `ready` says if there is an IdP |
| `POST /api/configuration` | Change it: see below |
| `GET /api/scenarios` | List the scenarios, with the declarations each one lacks |
| `GET /api/scenarios/{id}` | One scenario and its result so far |
| `POST /api/scenarios/{id}/attempts` | Start a scenario. Returns its exchanges |
| `GET /api/exchanges/{id}` | State: `not started`, `waiting`, `received`, `refused` (still waiting for a valid response) or `abandoned`, also after a refused one |
| `POST /api/exchanges/{id}/answers` | Answer the questions |
| `POST /api/exchanges/{id}/restart` | Forget the request of an exchange that is still waiting, and mark it as `restarted`. If the user had completed something, start the scenario again with a new profile instead: unless the IdP asks for everything again, a restarted exchange is not judged |
| `GET /api/report` | The report so far, with `has_not_met` and `summary` |
| `POST /api/report` | Write the report files now. Returns their paths, `has_not_met` and `summary`. 409 if no report is open |
| `POST /api/checks/{id}` | Answer a manual check of the open report, such as `R-3.1-a`: `{"answer": "no", "note": "…"}`, with `yes`, `no` or `unknown`. The note has at most 1000 characters, and `no` requires it |
| `DELETE /api/checks/{id}` | Clear that answer |
| `POST /api/reset` | Delete all the attempts of the open report, also from its saved file, but not the answers to the manual checks. It does not write the report first |

An exchange of a saved report that is not open answers 409 until the report continues.

An automated run needs no wizard if `config.json` names the metadata of the IdP. To change the configuration,
send only the fields to change:

```json
{"idp_metadata": "https://idp.example.org/metadata", "declarations": {"D-1": true, "D-4": true}, "clock_tolerance": "60s", "sign_requests": false}
```

- `idp_metadata` has to be an address, which is fetched now. To send the metadata itself, use
  `idp_metadata_xml` instead. If it has several IdPs, add `idp_entity_id`.
- A declaration that is missing in `declarations` is false.
- 400 if something is not valid, with the reason of each field in `fields` and, if you have to choose an IdP,
  the list in `idps`. 403 with `-allow-remote`. Nothing changes in either case.
- If it was open, a report of another IdP closes, and `closed_report` has its ID.

For each exchange, in order:

1. Wait until `wait_seconds` after the previous response, if the exchange has it. Once that response
   arrives, `GET /api/exchanges/{id}` also gives the exact time in `not_before`. Before it,
   `start_url` answers 425 with `Retry-After`.
2. Open `start_url` in the automated browser. Use a new browser profile for each scenario and
   the same one for all its exchanges. S-18 and S-19 need a profile in which the device was
   remembered before.
3. Complete the factors in `complete` if the IdP asks for them, and decline any other. If there
   is `pause_seconds`, complete the first factor at once and wait that long before the second.
4. Send the answers:

   ```json
   {"asked": ["password", "second-factor"], "completed": ["password"]}
   ```

   The factors are `password`, `second-factor` and `phishing-resistant`; `"asked": []` means that
   the IdP asked for nothing. They say what the user did, whatever the IdP asserts:

   - A factor enrolled and used during the login counts as that factor.
   - A passkey is `phishing-resistant`, also after a password.
   - If the IdP let the user choose, put all it offered in `asked` and the one used in `completed`,
     and add `"choice": true`. In S-18 and S-19, what was offered instead of the password is then not taken
     for a second factor asked for. In the other scenarios it changes no result.

   Two more fields are optional. They are ignored where they do not matter, and 400 if the value is unknown:

   - `user_verification`: whether the phishing-resistant authenticator asked for a PIN, fingerprint or face: `yes`, `no` or
     `unknown`. It matters if no password was completed: without a PIN, fingerprint or face, it is a single factor.
   - `pause`: where the pause of S-09 was: `between` the factors or `elsewhere`, also if you are not sure.

   What depends on one that is missing is not judged, and `not_judged` says why.

   If no valid response arrived, a refused one included, add `"still_trying": false` and `"way_out"`, which says if the page of the
   IdP offered any way forward or back. An exception or a dead-end page without a link back to the
   service is `"way_out": false`.

   To confirm the answers once a valid response has arrived, send them without `still_trying` and `way_out`.
   Those with either of them, sent before or after the response, are not judged: `GET /api/exchanges/{id}`
   then gives the state `received`, and `exchange.answers.still_trying` is `true`.

In the JSON report, a manual check that is asked has its `question` and, once answered, `declared_by_operator`, with `answer`, `note`,
`at` and the scenarios in `contradicted_by`. In the two that are not asked, it has `derived_from`, and no `answer` while it is open. It can
be open with every `answer` in `derived_from` at `yes`, if one of those entries has `contradicted_by`. The
`declared_by_operator` of the whole report counts the answers: `yes`, `no`, `no_to_recommendation`, `for_information`, `unknown` and
`unanswered`. The `outcome` of all of them is still `manual`, and `answers` still has what the tester answered in the scenarios.

The API gives the result at any time, so there is no need for the exit code. Stopping the suite with
SIGTERM also writes the open report.

## Docker

```sh
docker build -t refeds-mfa-conformance .
docker run --rm --user "$(id -u):$(id -g)" -p 127.0.0.1:8642:8642 -v "$PWD/data:/data" refeds-mfa-conformance
```

`data/` holds `config.json`, which you have to write from `config.example.json` with `listen` set to
`0.0.0.0:8642`, and the saved reports in
`data/runs/`, which outlive the container. The image runs with
`-allow-remote`, so publish the port only on `127.0.0.1`. The web makes and continues reports, but
does not change the configuration.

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
