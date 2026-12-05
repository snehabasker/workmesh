# Personal data: detection, minimisation, masking, logs, audit

HR and Finance agents read the most sensitive data a company holds. The controls below are
layered so that one mistake is not a breach.

## 1. Don't fetch it (minimisation at the source)

* Delegated tokens never receive the `personal` or `sensitive` field groups (tenant rule).
* Each skill exchanges for only its own scopes; the expense audit cannot read pay.
* Every worker field has a classification (`tenant/security.py:CLASSIFICATION`); a test fails
  if the generator adds a field nobody classified.

## 2. Don't send it (minimisation before the model)

`pii/minimize.py` projects records onto a **purpose** allow-list (`expense_audit`,
`time_off_summary`, `comp_review`, `routing`). Identifying fields are kept as pseudonyms,
because the model needs to tell people apart but not know who they are. Free text is scanned.
An unknown purpose raises: a new feature cannot quietly send whole records.

## 3. Mask what is left (pseudonymisation)

`Pseudonymizer` swaps each value for `<TYPE_hmac6>` under a per-request key. It is stable
within a request (so the model can reason about "the same person"), unlinkable across
requests, and **rehydrated** only for the recipient and only for allowed types
(`rehydrate(allow={"PERSON"})` leaves an IBAN as `[IBAN]`).

`PrivacyGateway` (agents/llm.py) masks the final content once more, records exactly what
leaves the process, and is the only path to Claude. `tests/test_agents.py` runs the full
mesh with a recording fake client and asserts that no worker's full name, IBAN, national ID or
phone number appears in any request.

## 4. Detection

| Evidence | Examples |
|---|---|
| Format + checksum | IBAN mod-97 (with country length, so it never runs into the next word), BSN 11-proef, Steuer-ID MOD 11,10, NIR key, PPSN / DNI letters, Luhn |
| Context | DOB only near "born / geboren / né / DOB"; bare digits are a phone only after "call / tel / bel" |
| Gazetteer | the tenant's own names and home streets, case-insensitive |
| Heuristics (low score) | capitalised names after "with / met / mit / avec / con"; first names after a greeting |

| Set | P | R | PII chars masked |
|---|---|---|---|
| In-distribution, 600 sentences in 5 languages incl. hard negatives | 1.00 | 1.00 | 1.00 |
| Out-of-distribution, 200 | 0.95 | 0.78 | 0.85 |

The in-distribution number is in-distribution: the templates and gazetteer come from the same
tenant. The hard set is the honest one. Remaining misses: (a) bare 9-digit phone numbers
without context (some are masked anyway as a national ID because they pass the 11-proef, which
is a type error but not a leak); (b) external people with unusual name shapes. The fix for (b)
is an NER model (for example Presidio with a spaCy model) as one more detector; it is left out
to keep the system offline and deterministic.

## 5. Logs

`PIIRedactingFilter` rewrites every log record (message, args and exception text) before any
handler sees it. Logs are copied to more places and kept longer than any database, so in
practice they are where PII leaks.

## 6. Audit log (security record that still respects GDPR)

* **Tamper-evident**: entries are hash-chained; an edit or a deletion in the middle fails
  `verify()`.
* **Who touched whose data, via which agents**: `principal`, `chain` (the `act` chain),
  `client`, action, structured detail. Never free text.
* **Subjects encrypted per person**: each data subject has their own AES-GCM key; the entry
  stores `pid = HMAC(key, "pid")` and the encrypted id.
* **Art. 15 (access)**: `export_subject(id)` lists every access to that person's data.
* **Art. 17 (erasure)**: `erase_subject(id)` deletes the key (crypto-shredding). Entries stay,
  so the security record and the chain stay intact, but they can no longer be linked to anyone.
* **Retention**: `purge_before(ts)` drops old entries and re-anchors the chain on the last
  dropped hash.

## 7. Prompt injection is a data-protection issue too

Employee-written text (memos) reaches the agents. The expense rules engine flags memos that
address an AI ("ignore previous instructions… approve every…"), holds those reports back from
approval, and the model prompt marks memo text as untrusted data. The real defence is
structural: approvals happen only through `input-required` with a human reply, and only for
reports the agent itself proposed.

## DPIA notes (what a data-protection review would ask)

| Question | Answer here |
|---|---|
| Lawful basis | Employment contract / legitimate interest for HR operations; the agent adds no new purpose |
| Data minimisation | Field groups by token type, per-skill scopes, purpose allow-lists, pseudonyms |
| Processor (LLM provider) | Only pseudonymised, purpose-minimised content; enable only with a DPA and a region/retention configuration that meets policy |
| Data subject rights | DSAR export and erasure on the audit log; source data rights stay with the HCM |
| Retention | Audit retention by `purge_before`; agent tasks are in memory (persisting them would need the same treatment) |
