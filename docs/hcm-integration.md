# Integrating with an HCM: SOAP, RaaS, REST

Enterprise HCM platforms (Workday is the reference point for this project) expose data
through several integration styles, and a real integration usually uses more than one. The
mock tenant in `tenant/app.py` reproduces their *shape and behaviour*: the subset of element
names, paging, security and failure modes an integration has to handle. It is not a copy of
any vendor's WSDL or API.

| Surface | Endpoint here | Real-world counterpart | Use it for |
|---|---|---|---|
| SOAP | `POST /ccx/service/{tenant}/Human_Resources/v45.0` `Get_Workers` | Workday Web Services (WWS): versioned SOAP operations per functional area (`Human_Resources`, `Financial_Management`, ...) in the `urn:com.workday/bsvc` namespace | full business objects with *response groups* (include personal data? compensation?), paging via `Response_Filter`, and writes (in real WWS) |
| RaaS | `GET /ccx/service/customreport2/{tenant}/{owner}/{report}?format=json\|csv&Prompt=...` | Reports-as-a-Service: a custom report, enabled as a web service, called by URL; prompts become query parameters; output in JSON (`Report_Entry`), CSV, XML | bulk, flat, already-joined reads (one call for the whole team instead of N worker calls) |
| REST | `/ccx/api/v1/{tenant}/workers`, `/expenseReports`, `.../approve` | the newer REST APIs (resource style, OAuth 2.0) | single records, simple writes, UI-like access |

## What the connector handles (`integration/connector.py`)

* **OAuth 2.0 bearer** on every surface, a fresh token on 401 (once), and least-privilege
  tokens per skill (token exchange).
* **Rate limits**: 429 + `Retry-After` honoured (capped); 502/503/504 and connection errors
  retried with exponential backoff and full jitter.
* **Errors as types**: 403 → `Forbidden(scope)` (the agent turns it into `auth-required`),
  404 → `NotFound`, 409 → `Conflict`, SOAP faults → `SoapFault(code)`.
* **Paging**: REST offset/limit and SOAP `Page` / `Total_Pages` iterators.
* **Safe XML**: defusedxml on both sides; a DTD or external entity is refused (XXE and
  billion-laughs tests in `tests/test_tenant.py`).

Which agent skill uses which surface (on purpose, to show all three):
`team_overview` → REST; `time_off`, `expense_audit` → RaaS; `comp_review` → SOAP with
`Include_Compensation`; approvals → REST.

## Platform tooling this project does not reproduce

* **Workday Studio**: Eclipse-based IDE for complex integrations (assemblies, mediation,
  transformation, scheduled and event-driven launches) running *inside* the tenant. The
  connector here plays the role of an external integration; in Studio, the same retry,
  paging and error handling would be assembly steps.
* **Enterprise Interface Builder (EIB)** and **Core Connectors**: low-code and packaged
  integrations for common file-based flows (outbound report → transform → SFTP).
* **Workday Extend**: building custom apps *on* the platform (its own objects, UIs and
  orchestrations, using the tenant's security model). The tenant security rules here
  (security-group-like roles, field groups, row scoping) are the model an Extend app inherits.
* **Integration System Users (ISU)**: the service identity integrations run as; the
  `payroll-sync` client-credentials client is the analogue (directory scope only).

## Agent platform

Workday has announced agent-platform work: an agent "system of record" for managing agents
alongside people, an agent partner network, and support for open agent protocols (MCP and
A2A). Names and architecture change quickly, so **check the current product pages before
relying on any specific name**. The design point this project makes is
vendor-neutral: agents act with *delegated, narrowed* user authority, the system of record
stays the authorization point, and agents interoperate over A2A rather than through private
plugins.
