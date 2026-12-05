"""Data minimisation for LLM context (GDPR art. 5(1)(c)): purpose-bound field allowlists.

Before any record reaches a model it is projected onto the fields its *purpose* needs; free
text that survives the projection is pseudonymised. Unknown purposes fail closed (KeyError),
so a new skill cannot quietly send everything.

`IDENTIFYING` fields are kept but pseudonymised (the model needs to tell people apart, not know
who they are); `FREE_TEXT` fields are scanned for PII.
"""

from __future__ import annotations

from collections.abc import Iterable

from workmesh.pii.mask import Pseudonymizer

PURPOSES: dict[str, frozenset[str]] = {
    # expense audit: amounts, dates, categories, the memo; never bank details or who exactly.
    "expense_audit": frozenset({"Report_ID", "Line_ID", "Employee_ID", "Worker", "Date",
                                "Category", "Merchant", "Amount", "Currency", "Receipt", "Memo",
                                "Nights", "Nightly_Rate", "Country", "Status", "rules"}),
    # team leave planning: balances only.
    "time_off_summary": frozenset({"Employee_ID", "Worker", "Allowance_Days", "Taken_Days",
                                   "Balance_Days"}),
    # pay review: band position, not the person's identity.
    "comp_review": frozenset({"Employee_ID", "Worker", "Job_Level", "Compa_Ratio",
                              "Range_Min", "Range_Mid", "Range_Max", "Base_Pay", "Currency"}),
    # routing a request: the user's words only.
    "routing": frozenset({"text"}),
}
IDENTIFYING = frozenset({"Worker", "Employee_ID"})
FREE_TEXT = frozenset({"Memo", "text"})


def minimize(rows: Iterable[dict], purpose: str, pseudo: Pseudonymizer) -> list[dict]:
    allowed = PURPOSES[purpose]  # KeyError on an unknown purpose: fail closed
    out = []
    for row in rows:
        kept = {}
        for k, v in row.items():
            if k not in allowed:
                continue
            if k in IDENTIFYING and v:
                kept[k] = pseudo.token("PERSON" if k == "Worker" else "EMPLOYEE_ID", str(v))
            elif k in FREE_TEXT and isinstance(v, str) and v:
                kept[k] = pseudo.mask(v)
            else:
                kept[k] = v
        out.append(kept)
    return out
