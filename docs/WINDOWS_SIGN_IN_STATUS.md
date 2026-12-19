# Windows sign-in: status and Phase 3 entry criteria

This text opened the [README](../README.md) until December 2026. It was moved here
unchanged, with links adjusted for this folder, so that the README can lead with the
working Python application. The README keeps the status table, the limitation warnings
and a summary.

## Current status

| | |
|---|---|
| **Phase 1 - standalone Python application** | **Complete.** Enrollment, authentication, liveness, encrypted templates, rate limiting, CLI, demo window, evaluation tooling, all covered by the CI test suite. |
| **Phase 2 - security and feasibility review + inert native scaffold** | **Complete.** Architecture review, four ADRs, and a non-activating C++ IPC contract scaffold under [`native/`](../native/). |
| **Phase 3 - an actual Windows Credential Provider** | **Not started, and gated.** **Every** Part B entry criterion must pass first - see [entry criteria](PHASE2_ACCEPTANCE_CRITERIA.md). B1, B2, B15, and B17 are the most architecture-critical, but they are not the whole gate. |

**No Credential Provider is registered. No Windows service is installed. No
Windows password is handled anywhere in this repository.** Nothing here reads
or changes Windows authentication, registry, LSA, Winlogon, LogonUI, Credential
Guard, or Windows Hello state.

### The Phase 2 result, stated plainly

The [Phase 2 security review](PHASE2_SECURITY_REVIEW.md) reached
**CONDITIONAL GO** - and the condition changes the product:

> The originally intended use case - **face unlock for a local Windows account
> on a personal machine** - is a **NO-GO**. There is no documented, publicly
> supported Windows credential mechanism that lets a third-party credential
> provider authenticate a *local* account without handling that account's
> password, which this project forbids absolutely.

| Windows account type | Result |
|---|---|
| Local Windows account | **NO-GO** |
| Microsoft account (MSA) | **NO-GO** |
| Active Directory domain account | **CONDITIONAL GO** - needs a domain controller, an enterprise PKI, certificate enrolment, account mapping, and CRL/OCSP reachable before sign-in |
| Microsoft Entra ID account | **DEFERRED - unproven** |

Why: certificate logon is Kerberos PKINIT and terminates at a KDC holding an
AD DS account object; Windows Hello for Business has no local-account
deployment model; and there is no public API by which a third party can gate
the Windows Hello NGC container. Each of those is quoted from Microsoft's own
documentation in
[ADR-0001](adr/0001-windows-account-and-credential-strategy.md).

So for a personal machine, this repository's application-level control **is**
the answer, not a stepping stone to one.

### What has to be true before Phase 3

**Every entry criterion in
[`docs/PHASE2_ACCEPTANCE_CRITERIA.md`](PHASE2_ACCEPTANCE_CRITERIA.md)
Part B must pass** - B1, B2, B3, B4, **B4a**, B5-B14, B15, **B16**, **B17**,
and **B18** - **and** the repository owner must record explicit written
approval. The identifiers are not a contiguous range, so "B1-B15" would
silently omit four of them. Refer to the gate as *"every Part B entry
criterion, including B4a, B16, B17, and B18"*.

Five of those are the most architecture-critical, in the sense that failing any
one of them would invalidate the design rather than merely delay it. One of the
five, B17, is now cleared:

- **B1** - whether a third-party Session 0 service can open a camera before
  interactive logon. If this cannot be cleared using documented APIs, the
  architecture is a NO-GO outright.
- **B2** - whether pre-logon latency and reliability are acceptable.
- **B15** - whether *any* password-free, OS-mediated mechanism exists to
  authorize a pre-logon enrollment. An earlier design claimed
  `CredUIPromptForWindowsCredentials` did this; that was wrong - the API returns
  the credential blob to the caller and does not validate it - so the claim was
  withdrawn and no replacement is proposed. Without one, enrollment cannot be
  authorized safely at all.
- **B17** - the verification path must make no outbound network connections.
  **Cleared in Phase 2.5.** It was the one design conflict in the gate: the
  dependency set could not meet it while MediaPipe uploaded telemetry to
  `play.googleapis.com` with no supported opt-out. That dependency is gone and
  the observed result is zero external endpoints over 20 runs - see
  [`docs/PHASE2_5_B17_RESEARCH.md`](PHASE2_5_B17_RESEARCH.md) and
  [ADR-0005](adr/0005-mediapipe-telemetry-and-the-offline-claim.md).
  It covers network silence only - not whether the replacement still detects
  liveness as well as what it replaced, which is B18.
- **B18** - the liveness replacement must be validated against **real input**.
  Phase 2.5 swapped the runtime that computes the liveness inputs, and showed
  it agrees with the old one on a synthetic corpus. That is not evidence the
  control still works: synthetic agreement says nothing about false-accept and
  false-reject rates or spoof resistance, and the corpus provably cannot reach
  the configured `blink_score_high` of 0.40 - MediaPipe itself only reaches
  about 0.21 on drawn faces. **OPEN**, and not satisfiable by more synthetic
  measurement. A proposed protocol and data-handling plan exists in
  [`docs/B18_REAL_INPUT_VALIDATION_PLAN.md`](B18_REAL_INPUT_VALIDATION_PLAN.md),
  awaiting an owner decision - the plan itself clears nothing, and no camera or
  real-face testing may begin before that decision is recorded.
  The other three above are still open too.

**The rest are not optional.** They include the AD + PKI lab (**B4**),
verification against a Full Enforcement domain controller (**B4a**), the
disposable-VM policy (**B5**), the rehearsed recovery runbook (**B6**), the
owner's product-scope decision (**B7**), the native re-implementation plan
(**B10**), an independent Windows-authentication security review (**B11**), and
a cancellable-backend design if in-flight cancellation is in scope (**B16**).

On certificates specifically: a **strong** account binding is required. Per
Microsoft's KB5014754, UPN and other name-based mappings are weak and are denied
by domain controllers in Full Enforcement (since 11 February 2025), and the
compatibility rollback key has been unsupported since 9 September 2025.
