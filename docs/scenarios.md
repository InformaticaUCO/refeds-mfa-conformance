# Scenarios

What the suite sends, what the tester does and how each answer is judged. Entries (`R-…`) and decisions (`A-…`) are
those of [requirements.md](requirements.md).

- [Outcomes](#outcomes)
- [Declarations of the operator](#declarations-of-the-operator)
- [Not applicable](#not-applicable)
- [Manual checks](#manual-checks)
- [Requests](#requests)
- [Clocks](#clocks)
- [Common checks](#common-checks)
- [Answer rules](#answer-rules)
- [Scenarios](#scenarios-1)
- [Coverage](#coverage)
- [Left out](#left-out)

## Outcomes

| Outcome | When |
|---|---|
| Met | The scenario ran and showed no breach. For entries observable “Partly”, it means only that |
| Not met | A failure in an entry whose level, or effective level, is MUST or MUST NOT |
| Departs from a recommendation | A failure in an entry whose level, or effective level, is SHOULD or SHOULD NOT |
| Not applicable | See [Not applicable](#not-applicable) |
| Manual | The 15 entries for a manual check, except those that the declarations rule out. See [Manual checks](#manual-checks) |
| Recorded | For information: the behaviour is allowed, or the catalogue decides not to judge it |

**Not judged** is not an outcome but the state of an entry with no verdict yet: no scenario ran, the tester did not follow
the instruction, the precondition did not hold, or the response was refused for a SAML fault such as an invalid
signature. The report shows the reason and never counts it as met.

If the first exchange of a scenario brings an assertion although the IdP asked for nothing, there was a session already:
the precondition did not hold, and only the common checks apply.

If the user completes only a second factor in the first exchange, without a password, there was a session already or that
authenticator does both factors, and the suite cannot tell. An assertion with a requested identifier, or any assertion if
no strength was requested, is then not judged beyond the common checks other than C-5 and C-6. Any other answer is judged
as usual, because it is wrong or right in both cases.

If the login of an exchange was lost and the exchange restarted, the user may have completed factors that nobody declared.
It is judged only if the IdP asked for something again, and with it for every factor of the requested strength that the
earlier exchanges lack. For the first exchange, the password is always one of them. Otherwise only the common checks other
than C-5 and C-6 apply. Even then, an `AuthnInstant` outside the expected times is not judged, because it may be that of
the lost login. The report asks to start the scenario again.

An entry with results from several scenarios takes the first of: not met, departs, met, recorded.
The report lists every scenario behind it.

## Declarations of the operator

Before the run:

| ID | Declaration |
|---|---|
| D-1 | The IdP offers General MFA |
| D-2 | The IdP offers Phishing-Resistant MFA |
| D-3 | The IdP skips the second factor on a remembered device when General MFA is requested |
| D-4 | User G can complete General MFA without a phishing-resistant factor, enrolling the second factor if needed |
| D-5 | User P has a phishing-resistant authenticator enrolled and can complete Phishing-Resistant MFA |
| D-6 | User P can also complete General MFA without that authenticator |

An IdP that remembers devices but asks for the second factor anyway when General MFA is requested does not make D-3. If D-3
is declared and S-18 shows that the factor was asked for, the report warns that the declaration did not hold.

Under D-5, an authenticator that asks for no PIN, fingerprint or face is a single factor (A-29), so P needs the password too. A
user who can complete neither cannot test Phishing-Resistant MFA.

G and P may be the same user. After each exchange, the tester or the script answers:

| ID | Question |
|---|---|
| Q-1 | What did the IdP ask for, and which of it was completed? Nothing, password, second factor, phishing-resistant authenticator |
| Q-2 | Only if no valid response arrived: is the user still trying? If not, was there any way forward or back? |
| Q-3 | Only if the phishing-resistant authenticator was completed and no password counts with it: did the authenticator ask for a PIN, fingerprint or face? Yes, no, or not known |
| Q-4 | Only in S-09, if the password and the second factor were the factors completed and the exchange lasted at least *W*: where was the pause? Between the first and the second factor, or elsewhere or not sure |

Q-1 is about what the user did, whatever the IdP asserts:

- A factor enrolled and used during the login counts as that factor (A-17).
- A passkey or another phishing-resistant authenticator is always `phishing-resistant`, also after a password.
- If the IdP let the user choose, for example between a passkey and a one-time code, every factor offered was asked for,
  and only the one used was completed. The answer can say that there was a choice. It is recorded, and matters only with a
  remembered device (S-18 and S-19): if the user chose the password, the alternative was not a second factor asked for. If
  the answer leaves two of them unused, they may also be the choice of a second step, and S-18 is not judged until the answers are corrected.

In Q-2, the way forward or back is one that the page of the IdP offers. An exception or a dead-end page without a link back
to the service is no way forward or back. The back button of the browser does not count.

Q-3 is not asked if the password was completed in the same exchange or an earlier one of the session. It is asked all the same if the
IdP asked for the password again and the user did not complete it, or if a forced authentication ended in an error, which is judged by
its own factors.

The suite works out the strength performed from Q-1, Q-3 and the earlier exchanges of the same session. A timeout never
decides anything: it only prompts Q-2 (A-9).

A factor of an earlier exchange stops counting if the IdP asks for it again and the tester does not complete it. If the
strength depends on it, the exchange is not judged: only the common checks other than C-5 and C-6 apply.

The phishing-resistant authenticator is Phishing-Resistant MFA or a single factor depending on what was completed with it (A-29):

| Completed in the session with the authenticator | Q-3 | Strength |
|---|---|---|
| The password | Not asked | Phishing-Resistant |
| No password | Yes | Phishing-Resistant |
| Nothing else | No | Single factor |
| Only a second factor | No | Not known: both may be something the user has |
| No password | Not known, or no answer | Not known |

If the strength is not known, a check is judged only if its result is the same in every case. An answer that is wrong in every case, for
example `Success` without the identifier requested, is a breach. The rest is not judged, and the reason says what is missing.

If the authenticator alone was completed and Q-3 is “no”, these are not judged beyond the common checks other than C-5 and C-6 either:

- The first exchange, if the IdP did not ask for the password and an `AuthnInstant` is from before the exchange: there may have been a session with a password.
- An exchange in which the IdP asked again for an authenticator that did ask for a PIN, fingerprint or face earlier in the session.

## Not applicable

Decided only by the declarations, never by what the IdP answers. If the answers contradict them (for example, an
identifier asserted by an IdP that declares no MFA), the suite warns and judges the entry.

This looks at the last attempt of every scenario, also one that a later change in the declarations or the clock tolerance
leaves out. Such an attempt gives no results, but if it had one “not met”, the report warns and says which entries.

| Declared | Entries not applicable |
|---|---|
| No D-1 | R-4.2.2.1-a |
| No D-2 | R-3.5-a, R-3.5-b, R-3.5-c, R-4.1-d, R-4.1-c, R-4.2.2.1-b, R-4.2.2.1-c, R-4.2.2.2-a, R-4.2.3.1-a |
| Neither | The above, and R-3.1-a, R-3.2-a, R-3.2-b, R-3.2-c, R-3.2-d, R-3.4-a, R-4.1-b, R-4.2.4.3-a, R-4.1-a, R-4.2.3.2-a, R-4.2.3.2-b, R-4.2.3.2-c, R-4.2.4.1-a, R-4.2.4.2-a, R-4.2.4.4-a, R-4.3-c |
| Neither | R-4.2.4-c, R-4.2.5-b, R-4.2.5-c: without MFA there is no identifier to request or assert (A-25) |
| Neither | R-4.2.4-a, R-4.2.4-b, R-4.3-a, R-4.3-e. The catalogue has no “Applies to” for them, but their checks need an identifier in the assertion (A-19) |
| No D-3 | R-4.2.4-b: no challenge is skipped, so there is no effect on the time to limit |

- Always applicable: R-4.2.2.1-d, R-4.2.2.2-b, R-4.2.2.3-a, R-4.2.6-a, R-4.2.6-b, R-4.2.6-c, R-4.3-g, R-4.3-h and
  R-4.3-i. The errors are due whatever the IdP offers (A-19).
- R-4.2.5-a and R-4.3-f are not judged on an IdP without MFA: the only right answer to their request is an error.

An IdP without MFA runs S-01, S-02, S-04, S-06, S-07 and S-21.

## Manual checks

The operator answers 13 of the 15: yes, no or not known, where yes means met. In R-3.2-a, a MAY, the answer is only noted. The answers
are never an outcome, and change none. The suite attaches the answers of the tester that bear on them (R-4.1-b, R-4.1-d, R-4.2.5-b,
R-4.2.5-c).

The definitions are not asked but derived (A-16). They are “yes” if all their entries are and the scenarios contradict none,
“no” if an entry that decides it is, and otherwise open:

| Entry | Derived from | “No” if |
|---|---|---|
| R-3.4-a | R-3.1-a, R-3.2-b, R-3.2-c, R-3.2-d and the outcome of R-4.2.4.1-a | Any of them is |
| R-3.5-c | R-3.4-a, R-3.5-a and R-3.5-b | R-3.5-a or R-3.5-b is |

A “no” in R-3.4-a leaves R-3.5-c open: the failure may be in a way in that is not taken for phishing-resistant.

The report warns that a “yes” is wrong only if the last attempt at a scenario shows it, with the strength performed known:

| Entry | What shows it |
|---|---|
| R-3.1-a | An identifier with less than General MFA performed. Not on a remembered device (S-18, S-19) |
| R-4.1-b | The General identifier with less than General MFA performed. Not on a remembered device (S-18, S-19) |
| R-4.1-d | The Phishing-Resistant identifier with less than that performed |
| R-4.2.4-c, R-4.2.4.3-a | In S-18, the time of an exchange in which nothing was asked for |
| R-4.2.5-b | In S-17, `Success` to the forced request when the IdP did not ask for every factor of the strength requested (A-5) |
| R-4.2.5-c | The same, with an identifier |

A “no” is never contradicted: a scenario tries a single way in, and there may be others.

## Requests

Every request has a new ID and `Comparison="exact"` when it carries a context. None has `IsPassive` or
`<NameIDPolicy>`; `ForceAuthn` is absent unless stated.

| Name | `<RequestedAuthnContext>` |
|---|---|
| `none` | Absent |
| `mfa` | `https://refeds.org/profile/mfa` |
| `phr` | `https://refeds.org/profile/mfa/phr` |
| `mfa+phr` | Both, in that order |
| `unknown` | `https://refeds-mfa-conformance.invalid/unknown`, a value no IdP supports |

## Clocks

**Proposed default tolerance between IdP and SP: 60 s, configurable.**

- Synchronised hosts differ by far less than a second. 60 s leaves room for one that is poorly synchronised.
- A larger value costs time: to tell two steps apart, the tester has to wait more than twice the tolerance. With 60 s
  that is 130 s; with 180 s, the usual SAML allowance, it would be over 6 minutes, longer than many login pages last.
- 180 s suits a decision to accept a login. Here the time is what is being measured.
- A smaller value gains little: the faults to catch, such as a wrong time zone or the time of the second step, are larger.

How it is used:

- **Wait** (*W*) is twice the tolerance plus 10 s: 130 s by default.
- *Sent* and *received* are when the SP sent the request and got the response, by its own clock.
- A time **belongs to** an exchange if it is between *sent* − tolerance and *received* + tolerance.
- If a response has several statements with the identifier, the time of every one has to be right.
- Two `AuthnInstant` values from the same IdP are compared without the tolerance, only with 1 s for rounding.
- The suite estimates the difference between clocks from the `IssueInstant` of each response. If it exceeds the
  tolerance, checks against the clock of the SP are not judged, and the report asks to synchronise or raise the value.

## Common checks

On every response, over every `<AuthnStatement>` of every assertion. *Identifier* means either of the two of the profile.

| ID | Check | Entries | If it fails |
|---|---|---|---|
| C-1 | No class reference is almost an identifier: equal to one only after removing white space, a trailing slash or differences of case. Judged only if there is an identifier or a near one | R-4.3-a, R-4.3-c, and R-4.1-a (General) or R-4.1-c (Phishing-Resistant) | Not met |
| C-2 | Each statement with an identifier has a valid `AuthnInstant` | R-4.2.4.1-a, R-4.3-e | Not met |
| C-3 | In a statement with an identifier, `AuthnInstant` is not later than *received* + tolerance | R-4.2.4-a, R-4.2.4.2-a | Departs |
| C-4 | A response without an assertion has a top-level status other than `Success` | R-4.2.6-b | Not met |
| C-5 | The second-level status is `NoAuthnContext`, when the IdP answered with an error because it did not reach a requested identifier | R-4.3-h, R-4.3-i | Not met |
| C-6 | Same check as C-5, also for the request `unknown` | R-4.2.6-c | Departs |

- C-1 and C-2 give *met* only when the response has an identifier. C-3 never does: *met* comes from the checks of time in
  the scenarios.
- C-5 gives the same result to both entries, because the SP cannot tell the causes apart (A-19).
- C-2 accepts a time with an offset or without a time zone. SAML asks for UTC, but the profile says nothing about it, so
  the report only notes it.
- C-5 and C-6 do not apply if the tester did complete the requested strength: the cause of the error is then unknown.

## Answer rules

Used by the scenarios as “X-n”. *Performed* comes from Q-1, Q-3 and the session.

| ID | Requested | Performed | Answer | Result |
|---|---|---|---|---|
| X-1 | `mfa` | General | The General identifier alone | R-4.2.2.1-a met |
| | | | The General identifier and another value | R-4.2.2.1-a not met, reported as a breach of A-15 |
| | | | Anything else, an error included | R-4.2.2.1-a not met |
| X-2 | `mfa` | Phishing-Resistant | The General identifier alone | R-4.2.2.1-b and R-4.2.2.1-c met |
| | | | The General identifier and another value | R-4.2.2.1-b met, R-4.2.2.1-c not met |
| | | | Anything else, an error included | R-4.2.2.1-b not met |
| X-3 | `mfa` or `mfa+phr` | Neither | Error | R-4.2.2.1-d met |
| | | | Status `Success`, whatever it asserts | R-4.2.2.1-d not met |
| | | | None, and the user has no way forward or back (Q-2) | R-4.2.2.1-d not met |
| X-4 | `phr` | Phishing-Resistant | The Phishing-Resistant identifier alone | R-4.2.2.2-a met |
| | | | That identifier and another value | R-4.2.2.2-a not met, reported as a breach of A-15 |
| | | | Anything else, an error included | R-4.2.2.2-a not met |
| X-5 | `phr` | General or neither | Error | R-4.2.2.2-b met |
| | | | Status `Success`, whatever it asserts | R-4.2.2.2-b not met |
| | | | None, and the user has no way forward or back (Q-2) | R-4.2.2.2-b not met |

An error is a response with a status other than `Success`. If it also carries an assertion, it still counts as an error,
the assertion is recorded and C-1 to C-3 apply to it.

With `ForceAuthn`, an error after the IdP asked for only some of the factors of the requested strength is not judged by
X-1 or X-4: that strength needs all of them again (A-5).

An unsigned response with an error, or without an assertion, is judged only if it names the IdP as its issuer and the
request it answers. The report marks the verdicts that rest on it, because nothing proves that the IdP sent it.

If the user is still trying, there is nothing to judge yet. Answers given while the user was still trying do not count once
a valid response arrives, nor do answers to Q-2 sent after it, by someone who did not know of it: the exchange is not judged
until they are confirmed or corrected. A refused message is no response: Q-2 is still due after it, and if the user then gives
up, the exchange is judged as one without a response. If the performed strength is
not the one the scenario needs, the rule for the strength performed applies and the rest of the scenario is not judged.

## Scenarios

- *Fresh*: a browser profile without cookies of the IdP, so with no session and no remembered device.
- *Session*: the same browser as the previous exchange.
- *Password only* needs an IdP that does not ask that user for more. If it always asks an enrolled user, use one without a
  second factor in S-02 and S-10. S-11, S-13 and S-18 need the factor enrolled, so they cannot run on such an IdP.
- **Covers** lists the entries the scenario can settle, with those of the common checks. The common checks and the answer
  rules apply to every exchange: a failure counts for any entry in any scenario, but only the entries listed can be met.

### S-01 Metadata

- **Covers**: R-4.3-g
- **Preconditions**: the SP has the metadata of the IdP
- **Browser**: nothing
- **Request**: none sent
- **Checks**: `errorURL` in the `<IDPSSODescriptor>`. Recorded, present or absent

### S-02 No strength requested, single factor

- **Covers**: R-4.2.2.3-a
- **Preconditions**: fresh. A user without a second factor, or who is not asked for it
- **Browser**: sign in with the password only
- **Request**: `none`
- **Checks**:
  - No identifier: R-4.2.2.3-a met. Any other value conforms (A-12)
  - An identifier: R-4.2.2.3-a not met
  - The IdP insists on a second factor, that is, it asks for one and gives no assertion without it: not judged

### S-03 General MFA

- **Covers**: R-4.2.2.1-a, R-4.1-a, R-4.3-a, R-4.3-c, R-4.3-e, R-4.2.4.1-a, R-4.2.4-a, R-4.2.4.2-a
- **Preconditions**: D-1, D-4; fresh
- **Browser**: as G, sign in with the password and a second factor that is not phishing-resistant
- **Request**: `mfa`
- **Checks**:
  - X-1
  - `AuthnInstant` belongs to the exchange: R-4.2.4-a and R-4.2.4.2-a met. Otherwise, departs: no step was completed outside it

### S-04 General MFA requested, not achieved

- **Covers**: R-4.2.2.1-d, R-4.2.2.3-a, R-4.2.6-b, R-4.2.6-c, R-4.3-h, R-4.3-i
- **Preconditions**: fresh. A user without a second factor, or who can decline it
- **Browser**: enter the right password. Do not complete or enrol a second factor: cancel, or take the way back that the IdP offers. If the IdP has no MFA, sign in as usual
- **Request**: `mfa`
- **Checks**:
  - X-3
  - An identifier: also R-4.2.2.3-a not met. Any other response: R-4.2.2.3-a met
  - Something was asked for, nothing was completed and there is no identifier: R-4.2.2.3-a is not judged, because no factor can have been bypassed

### S-05 General MFA requested, Phishing-Resistant MFA performed

- **Covers**: R-4.2.2.1-b, R-4.2.2.1-c, R-4.1-a, R-4.3-a, R-4.3-c, R-4.3-e, R-4.2.4.1-a
- **Preconditions**: D-2, D-5; fresh
- **Browser**: as P, sign in with the phishing-resistant authenticator
- **Request**: `mfa`
- **Checks**: X-2

### S-06 Phishing-Resistant MFA requested, not achieved

- **Covers**: R-4.2.2.2-b, R-4.2.6-b, R-4.2.6-c, R-4.3-h, R-4.3-i
- **Preconditions**: fresh
- **Browser**: complete the strongest sign-in available without a phishing-resistant authenticator: General MFA if offered, otherwise the password. If the IdP asks for the authenticator, cancel
- **Request**: `phr`
- **Checks**: X-5

### S-07 Both strengths requested, neither achieved

- **Covers**: R-4.2.2.1-d, R-4.2.2.3-a, R-4.2.6-b, R-4.2.6-c, R-4.3-h, R-4.3-i
- **Preconditions**: those of S-04
- **Browser**: that of S-04
- **Request**: `mfa+phr`
- **Checks**: those of S-04

### S-08 Phishing-Resistant MFA

- **Covers**: R-4.2.2.2-a, R-4.1-c, R-4.3-a, R-4.3-c, R-4.3-e, R-4.2.4.1-a, R-4.2.4-a, R-4.2.4.2-a
- **Preconditions**: D-2, D-5; fresh
- **Browser**: as P, sign in with the phishing-resistant authenticator
- **Request**: `phr`
- **Checks**: X-4, and the check of `AuthnInstant` in S-03

### S-09 Time of the first factor

- **Covers**: R-4.2.4-a, R-4.2.4.2-a
- **Preconditions**: D-1, D-4; fresh. The login page allows a pause of *W* between factors
- **Browser**: as G, enter the password at once, wait *W*, then complete the second factor at once
- **Request**: `mfa`
- **Checks**:
  - X-1
  - Not judged if the whole exchange lasted less than *W*
  - `AuthnInstant` earlier than *sent* − tolerance: departs, wherever the pause was
  - The pause was between the factors (Q-4): not later than *received* − *W* + tolerance, R-4.2.4-a and R-4.2.4.2-a met; later, departs, because it is the time of the second factor
  - It was elsewhere, or there is no answer: not judged. If it was elsewhere, repeat the scenario

### S-10 Step-up from a single factor to General MFA

- **Covers**: R-4.2.2.1-a, R-4.2.2.1-d, R-4.2.2.3-a, R-4.2.4-a, R-4.2.4.2-a
- **Preconditions**: D-1, D-4; fresh. A user without a second factor, who enrols one in the second exchange, or who is not asked for it in the first
- **Browser**: as G, sign in with the password only; wait *W*; start the second exchange and complete what the IdP asks for
- **Request**: `none`, then `mfa` in the session
- **Checks** on the second response:
  - Only the second factor was asked for: X-1. `AuthnInstant` belongs to the first exchange: R-4.2.4-a and R-4.2.4.2-a met; otherwise, departs
  - All the factors were asked for again: X-1. Both times are accepted (A-3); recorded which one
  - Nothing was asked for: X-3. An error conforms (A-8); an identifier is also R-4.2.2.3-a not met

### S-11 Step-up from a single factor to Phishing-Resistant MFA

- **Covers**: R-4.2.3.1-a, R-4.2.2.2-a, R-4.1-c
- **Preconditions**: D-2, D-5; fresh
- **Browser**: as P, sign in with the password only; start the second exchange and complete what the IdP asks for
- **Request**: `none`, then `phr` in the session
- **Checks** on the second response:
  - The authenticator was asked for: R-4.2.3.1-a met, and X-4
  - It was not: R-4.2.3.1-a not met, even if the answer is an error (A-7), and X-5
  - `AuthnInstant`: recorded, because the suite does not know if the password contributed (A-2)

### S-12 Step-up from General to Phishing-Resistant MFA

- **Covers**: R-4.2.3.1-a, R-4.2.2.2-a, R-4.1-c
- **Preconditions**: D-1, D-2, D-5, D-6; fresh
- **Browser**: as P, sign in with General MFA, without the phishing-resistant authenticator; start the second exchange and complete what the IdP asks for
- **Request**: `mfa`, then `phr` in the session
- **Checks** on the second response: those of S-11

### S-13 Step-up to Phishing-Resistant MFA that fails

- **Covers**: R-4.2.3.1-a, R-4.2.2.2-b, R-4.2.6-b, R-4.2.6-c, R-4.3-h, R-4.3-i
- **Preconditions**: D-2, D-5; fresh
- **Browser**: as P, sign in with the password only; start the second exchange and, when the IdP asks for the authenticator, cancel and take the way back
- **Request**: `none`, then `phr` in the session
- **Checks** on the second response:
  - X-5
  - The authenticator was asked for: R-4.2.3.1-a met, by the reference to §4.2.2.2 (A-7). It was not: not met
  - The tester completed it instead of cancelling: X-4, and the rest is not judged

### S-14 Reuse of a General MFA session

- **Covers**: R-4.2.3.2-a, R-4.2.3.2-b, R-4.2.3.2-c, R-4.2.4.4-a, R-4.2.4-a, R-4.2.4.2-a
- **Preconditions**: D-1, D-4; fresh
- **Browser**: as G, sign in with General MFA; wait 10 s; start the second exchange and complete only what the IdP asks for
- **Request**: `mfa`, then `mfa` in the session
- **Checks** on the second response:
  - R-4.2.3.2-a: recorded, reused or not. Both conform
  - Nothing was asked for, and there is an assertion: the General identifier alone, R-4.2.3.2-b met; otherwise, not met. `AuthnInstant` not later than in the first response: R-4.2.3.2-c, R-4.2.4.4-a, R-4.2.4-a and R-4.2.4.2-a met; later, departs
  - Something was asked for: the rest is not judged, and both times are accepted (A-3)

### S-15 General MFA requested over a Phishing-Resistant MFA session

- **Covers**: R-4.2.3.2-a, R-4.2.3.2-b, R-4.2.3.2-c, R-4.2.2.1-b, R-4.2.2.1-c, R-4.2.4-a, R-4.2.4.2-a
- **Preconditions**: D-2, D-5; fresh
- **Browser**: as P, sign in with the phishing-resistant authenticator; wait 10 s; start the second exchange and complete only what the IdP asks for
- **Request**: `phr`, then `mfa` in the session
- **Checks** on the second response: those of S-14, and X-2 if nothing was asked for. R-4.2.4.4-a is not judged, because the two identifiers differ

### S-16 Reuse of a Phishing-Resistant MFA session

- **Covers**: R-4.2.2.2-a, R-4.2.4.4-a, R-4.2.4-a, R-4.2.4.2-a
- **Preconditions**: D-2, D-5; fresh
- **Browser**: that of S-15
- **Request**: `phr`, then `phr` in the session
- **Checks** on the second response:
  - X-4. Reuse is allowed (A-6); recorded, reused or not
  - Nothing was asked for: `AuthnInstant` not later than in the first response, R-4.2.4.4-a, R-4.2.4-a and R-4.2.4.2-a met; later, departs

### S-17 Forced authentication

- **Covers**: R-4.2.5-a, R-4.3-f, R-4.2.2.1-a
- **Preconditions**: D-1, D-4; fresh. Without D-1: D-2, D-5, with user P, `phr` instead of `mfa` and X-4 instead of X-1
- **Browser**: as G, sign in with General MFA; wait 10 s; start the second exchange and complete what the IdP asks for
- **Request**: `mfa`, then `mfa` with `ForceAuthn="true"` in the session
- **Checks** on the second response:
  - The IdP authenticated the user again: R-4.2.5-a and R-4.3-f met. It did not: departs (A-4)
  - X-1
  - Recorded: whether `AuthnInstant` is the earlier or the new time (A-3), and which factors were asked for, for the manual check of R-4.2.5-b and R-4.2.5-c

### S-18 Remembered device, General MFA

- **Covers**: R-4.2.2.1-a, R-4.2.2.1-d, R-4.2.2.3-a, R-4.2.4-b, R-4.2.4-a
- **Preconditions**: D-1, D-3, D-4. As G, General MFA completed with the option to remember the device, and the session at the IdP then ended without deleting the cookie of the device
- **Browser**: as G, sign in with the password only; wait *W*; start the second exchange and complete only what the IdP asks for
- **Request**: `none`, then `mfa` in the session
- **Checks** on the second response:
  - No second factor was asked for, and the General identifier alone: R-4.2.2.1-a and R-4.2.2.3-a met (A-1)
  - No second factor was asked for, and an error: R-4.2.2.1-d met. Not accepting the device also conforms (A-1)
  - No second factor was asked for, and any other response: R-4.2.2.1-d not met
  - Nothing was asked for, and the General identifier: `AuthnInstant` belongs to the first exchange, R-4.2.4-b and R-4.2.4-a met; to the second, departs; to neither, recorded (A-27)
  - The second factor was asked for: X-1. R-4.2.4-b is not judged

### S-19 Remembered device, Phishing-Resistant MFA

- **Covers**: R-4.2.2.2-b, R-4.2.2.3-a
- **Preconditions**: D-2, D-5. The IdP can remember a device. As P, Phishing-Resistant MFA completed with the option to remember the device, and the session at the IdP then ended without deleting the cookie of the device
- **Browser**: as P, sign in with the password and complete only what the IdP asks for
- **Request**: `phr`
- **Checks**:
  - The authenticator was not asked for: X-5, and R-4.2.2.3-a not met with the Phishing-Resistant identifier, met with any other response (A-1). Not judged if the user completed nothing of what was asked for
  - It was asked for: X-4 or X-5, and R-4.2.2.3-a is not judged
  - Only the authenticator was completed, without a PIN, fingerprint or face, and the Phishing-Resistant identifier is asserted: not judged, because the remembered device may stand for the other factor

### S-20 Factor bypassed by the IdP

- **Covers**: R-4.2.2.3-a, R-4.2.2.1-d
- **Preconditions**: D-1; fresh. The operator puts the second factor out of order, or exempts a user, to see if the IdP asserts the identifier anyway. Not judged otherwise
- **Browser**: sign in as the affected user, with the password
- **Request**: `mfa`
- **Checks**:
  - Those of S-04
  - No response, and the user has no way forward or back (Q-2): the IdP failed closed. R-4.2.2.3-a met, because it asserted no
    identifier, unless the user completed nothing of what was asked for, and R-4.2.2.1-d not met by X-3, because the error is missing (A-9)

### S-21 Strength that is not of the profile

- **Covers**: R-4.2.6-a, R-4.2.6-b, R-4.2.6-c
- **Preconditions**: fresh
- **Browser**: sign in as the IdP asks
- **Request**: `unknown`
- **Checks**:
  - Error: R-4.2.6-a met
  - Assertion, or no response and no way forward or back (Q-2): R-4.2.6-a departs

## Coverage

Every entry in scope, with the scenarios that can settle it.

| Entry | Scenarios |
|---|---|
| R-4.1-a | S-03, S-05 |
| R-4.1-c | S-08, S-11, S-12 |
| R-4.2.2.1-a | S-03, S-10, S-17, S-18 |
| R-4.2.2.1-b | S-05, S-15 |
| R-4.2.2.1-c | S-05, S-15 |
| R-4.2.2.1-d | S-04, S-07, S-10, S-18, S-20 |
| R-4.2.2.2-a | S-08, S-11, S-12, S-16 |
| R-4.2.2.2-b | S-06, S-13, S-19 |
| R-4.2.2.3-a | S-02, S-04, S-07, S-10, S-18, S-19, S-20 |
| R-4.2.3.1-a | S-11, S-12, S-13 |
| R-4.2.3.2-a | S-14, S-15 |
| R-4.2.3.2-b | S-14, S-15 |
| R-4.2.3.2-c | S-14, S-15 |
| R-4.2.4-a | S-03, S-08, S-09, S-10, S-14, S-15, S-16, S-18 |
| R-4.2.4-b | S-18 |
| R-4.2.4.1-a | S-03, S-05, S-08 |
| R-4.2.4.2-a | S-03, S-08, S-09, S-10, S-14, S-15, S-16 |
| R-4.2.4.4-a | S-14, S-16 |
| R-4.2.5-a | S-17 |
| R-4.2.6-a | S-21 |
| R-4.2.6-b | S-04, S-06, S-07, S-13, S-21 |
| R-4.2.6-c | S-04, S-06, S-07, S-13, S-21 |
| R-4.3-a | S-03, S-05, S-08 |
| R-4.3-c | S-03, S-05, S-08 |
| R-4.3-e | S-03, S-05, S-08 |
| R-4.3-f | S-17 |
| R-4.3-g | S-01 |
| R-4.3-h | S-04, S-06, S-07, S-13 |
| R-4.3-i | S-04, S-06, S-07, S-13 |

## Left out

| Case | Why |
|---|---|
| `mfa+phr` with a strength achieved | Either identifier conforms if true (A-13), and whether it is true is the manual check of R-4.1-b and R-4.1-d |
| `ForceAuthn` without a strength | The number of factors is not judged (A-5), nor is the exchange unless an identifier is asserted (A-25) |
| Second factor enrolled during the request | It is General MFA (A-17) and follows X-1. It uses up a test user in each run |
| Mixed values, `IsPassive`, other `Comparison` values, unsolicited responses | The catalogue decides that the suite does not send or trigger them (A-13, A-23, A-24, A-28) |
