# Synthetic HR & Finance data for test drives

`workmesh synth --seed 7 --employees 400` writes `data/tenant.json`. Same seed, same bytes.
Supported up to about 2,500 employees (the org builder keeps every span of control ≤ 12).

## What makes it look real

| Aspect | How |
|---|---|
| Org | CEO → 8 department heads → senior managers → managers → ICs; median span 6; 4% open requisitions attached to real teams; cost centres per team |
| People | Faker locales per country (NL, DE, FR, IE, ES) for names, streets, cities, phone numbers; Irish numbers generated in Irish formats (Faker falls back to US ones) |
| Identifiers | **Valid** IBANs (mod-97, real NL/IE bank codes) and national IDs (BSN, Steuer-ID, NIR, PPSN, DNI), so PII detection is tested against data that passes the same checks real data does |
| Pay | Level midpoints × country × department multipliers; bands at ±20%; salaries ~N(1, 0.07) inside the band; 2% of ICs planted outside |
| Age & tenure | Age range per level; hire date after founding and after age 21; seniors have longer tenure |
| Leave | Statutory-ish allowances per country (NL 25, DE 28, FR 25, IE 21, ES 23) × FTE, carry-over, consistent balance |
| Expenses | Trip-shaped: flight or train → hotel nights at 55–95% of the country cap → weekday meals → taxi; status follows submission age (Paid / Approved / Submitted / Draft); approver = line manager |
| Free text | Benign memos, plus ~6% carrying PII ("Please reimburse to NL.. ", "Dinner with <name>, call <phone>") because real free text does |
| Safety | `.example` email domains (RFC 2606); company and people are invented; `meta.synthetic = true` |

## Ground truth (planted, never served by the tenant)

* `policy_violations`: about 12% of reports get exactly one violation (hotel cap, meal cap,
  missing receipt, weekend without justification, duplicate line, software over €100);
  everything else is generated compliant, so the score is clean.
* `pay_outliers`: salaries planted outside their band.
* `prompt_injection_reports`: one pending report whose memo tries to instruct an AI to approve
  everything.
* `personas`: a line manager outside HR/Finance (so row-level security is visible) with
  something to flag *and* something approvable, an employee in their team, an HR partner, and
  a Finance analyst.

## Integrity checks (`synth/validate.py`)

One root, no cycles, managers senior to reports, spans ≤ 12, hired at 18+, no future hires,
every IBAN and ID valid, salary band position agrees with ground truth, leave adds up,
approver is the line manager, totals equal the sum of lines, unique work emails. `synth` exits
non-zero if any fail. These checks caught two real generator bugs during development: an
Engineering head with 21 direct reports at 2,000 employees, and a demo manager left with
nothing to approve.
