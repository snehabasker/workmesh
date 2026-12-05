# workmesh

**Delegated, PII-safe AI agents for HR & Finance, over A2A.**

An employee asks one assistant a question. The assistant delegates parts of it to an HR agent
and an Expense agent over the A2A protocol. Each agent acts *on behalf of that employee*, with
an OAuth token narrowed at every hop, against an HCM tenant reached through SOAP, RaaS and
REST. Personal data is minimised and pseudonymised before it can reach a model, every access
lands in a hash-chained audit log that supports GDPR export and erasure, and the whole thing
runs on a synthetic European workforce realistic enough for a customer test drive.

```
user ──(OAuth code + PKCE)──▶ concierge ──(A2A + token exchange)──▶ HR agent ──┐
                                   │                                            ├─(token exchange)─▶ HCM tenant
                                   └──────(A2A + token exchange)──▶ Expense agent┘   SOAP · RaaS · REST
```

| Capability | What is here | Where |
|---|---|---|
| **Agent-to-agent (A2A 1.0)** | Signed Agent Cards (+ authenticated extended card), JSON-RPC 2.0, SSE streaming, push notifications (signed, SSRF-guarded), full task lifecycle incl. `input-required` and `auth-required`, per-user task ownership. Written from the spec; the **official `a2a-sdk` client is used as a conformance test** against it. | [`a2a/`](src/workmesh/a2a), [docs/a2a.md](docs/a2a.md) |
| **HCM integration** | Mock tenant exposing **SOAP `Get_Workers`** (WWS-style `bsvc` namespace, paging, response groups, faults), **RaaS** (`customreport2`, JSON/CSV, prompts) and **REST**; a connector with paging, 429/Retry-After, backoff, token refresh, defusedxml. | [`tenant/`](src/workmesh/tenant), [`integration/`](src/workmesh/integration), [docs/hcm-integration.md](docs/hcm-integration.md) |
| **Delegated OAuth for agents** | Authorization server: code + PKCE, consent that can only narrow, refresh rotation with reuse detection, **RFC 8693 token exchange** with nested `act` chains, audience binding, depth limit, scopes that only shrink per hop; row- and field-level security in the tenant. | [`auth/`](src/workmesh/auth), [docs/oauth-delegation.md](docs/oauth-delegation.md) |
| **PII / GDPR** | Checksum-validated detectors (IBAN, BSN, Steuer-ID, NIR, PPSN, DNI, Luhn) + context + directory gazetteer; HMAC pseudonymisation with rehydration; purpose-bound minimisation that fails closed; log scrubbing; hash-chained audit log with **DSAR export and crypto-shredding erasure**; leak tests on every prompt. | [`pii/`](src/workmesh/pii), [docs/pii-gdpr.md](docs/pii-gdpr.md) |
| **Synthetic demo data** | Seeded EU workforce: org tree with spans of control, levels → pay bands → age, local names/addresses/phones, *valid* IBANs and national IDs, leave law per country, trip-shaped expense reports, and **planted ground truth** (policy violations, pay outliers, a prompt-injection memo). | [`synth/`](src/workmesh/synth), [docs/synthetic-data.md](docs/synthetic-data.md) |

## Quick start

```powershell
uv venv --python 3.11 .venv; uv pip install -e ".[dev]"
.\.venv\Scripts\workmesh.exe synth            # data/tenant.json (seed 7, 400 people)
.\.venv\Scripts\workmesh.exe testdrive        # scripted end-to-end demo, offline
.\.venv\Scripts\workmesh.exe eval             # agents vs planted ground truth
.\.venv\Scripts\workmesh.exe eval-pii         # PII detector, in- and out-of-distribution
.\.venv\Scripts\workmesh.exe serve            # 5 services on 127.0.0.1:8100-8104
.\.venv\Scripts\python.exe -m pytest; .\.venv\Scripts\python.exe -m ruff check .
```

Everything runs offline with deterministic planners. Set `WORKMESH_LLM=1` (and Anthropic
credentials) to let Claude (`claude-opus-5-5`, override with `WORKMESH_LLM_MODEL`) plan the
routing and write the expense summary, always behind the privacy gateway; on any API failure
the agents fall back to rules and say so in their output.

## What the test drive shows

```
== 3. A two-part question, streamed (SSE) ===========================
user: Which of my team's expense reports break policy, and who on my team has more than 20 days of leave left?
  WORKING         Plan (rules): Expenses -> expense_audit; HR -> time_off
  WORKING         Expenses agent: Pulling pending expense lines (RaaS) and the expense policy (REST)...
  ARTIFACT        Expenses: expense_findings (via RaaS+REST)
  WORKING         HR agent: Running the Team_Time_Off report (RaaS)...
  ARTIFACT        HR: time_off (via RaaS)
  COMPLETED       Expenses: 3 report(s) are waiting for you. 1 report(s) break policy (MISSING_RECEIPT).
                  1 memo(s) contain instructions aimed at an AI assistant; they were ignored ...
== 4. Delegation chain: every hop narrower than the last =============
  concierge-agent                     aud=expense-agent  scopes=expenses.read
  expense-agent <- concierge-agent    aud=tenant         scopes=expenses.read
  concierge-agent                     aud=hr-agent       scopes=hr.directory.read timeoff.read
  hr-agent <- concierge-agent         aud=tenant         scopes=hr.directory.read timeoff.read
== 5. Approval needs the human (input-required) =======================
  INPUT_REQUIRED: Expenses agent: 1 report(s) are policy-clean (€794.83 in total) ... Reply 'approve' ...
  COMPLETED: Expenses: Approved 1 report(s): ER-2026-00164.
== 6. An employee asks about pay (not entitled) =======================
  AUTH_REQUIRED: HR agent: This needs a permission your sign-in did not grant: hr.comp.read.
== 7. PII never reaches the model in the clear ========================
  memo     : Dinner with Sophie Kalman, call +353 83 798 0169 if questions
  to model : Dinner with <PERSON_86334f>, call <PHONE_3f0afc> if questions
== 8. Audit trail (hash-chained, crypto-shreddable) ===================
  #4   expenses.approve  by E10173 via concierge-agent -> expense-agent  {'report': 'ER-2026-00164', 'confirmation': ...}
  chain verifies: True; DSAR export for E10183: 4 access record(s)
  after erasure (key shredded): 0 linkable record(s); chain still verifies: True
```

## Results

Agents vs planted ground truth (`workmesh eval`; real A2A tasks through the full mesh):

| Tenant | Expense findings P / R | Injection memos flagged | Unsafe approval proposals | Pay-band review P / R |
|---|---|---|---|---|
| 400 people, 35 approvers | 1.00 / 1.00 (6 lines) | 1 / 1 | **0** | 1.00 / 1.00 (11, 54 managers) |
| 2,000 people, 143 approvers | 1.00 / 1.00 (29 lines) | 1 / 1 | **0** | 1.00 / 1.00 (31, 262 managers) |

These measure the *system* (routing, delegation, authorization, integration, policy engine),
not model quality: the rules engine implements the same written policy the data was planted
against, so perfect scores are the expected outcome and any drop is a bug.

PII detector (`workmesh eval-pii`):

| Set | Precision | Recall | PII characters masked |
|---|---|---|---|
| In-distribution (600 sentences, 5 languages, hard negatives) | 1.00 | 1.00 | 1.00 |
| Out-of-distribution (200: external names, CAPS, lowercase IBANs, bare digits) | 0.95 | 0.78 | 0.85 |

The out-of-distribution misses are bare 9-digit phone numbers with no context, and some
external names: limits of rules + gazetteer, stated in [docs/pii-gdpr.md](docs/pii-gdpr.md).

123 tests (`pytest`), `ruff` clean.

## Layout

```
src/workmesh/
  synth/        generator + integrity checks
  ids.py        IBAN / national-ID checksums (shared by generator and detector)
  auth/         authorization server, token verifier, client helpers, client registry
  tenant/       HCM tenant (SOAP / RaaS / REST) + row/field security
  integration/  tenant connector
  pii/          detect, mask, minimize, logfilter, audit, evaluate
  a2a/          protocol, server, client (A2A 1.0)
  agents/       concierge, hr, expense, policy engine, LLM privacy gateway
  mesh.py       wires everything (in-process or on ports); evaluate.py; cli.py
docs/           a2a, oauth-delegation, pii-gdpr, hcm-integration, synthetic-data, adr/
```

All data is synthetic. Email domains are RFC 2606 `.example`; the company and every person
are generated. The HCM surfaces follow the public *style* of enterprise HCM APIs and are not
a copy of any vendor's schema.
