"""Realism and integrity checks for a generated tenant, plus the summary a demo owner reads.

A demo dataset that is wrong in an obvious way (a 19-year-old VP, a manager who reports to
their own report, an IBAN that fails its checksum) ruins a customer test drive faster than
a missing feature. Every check here is cheap and runs on every generation.
"""

from __future__ import annotations

import statistics
from collections import Counter
from datetime import date

from workmesh import ids


def check(data: dict) -> list[str]:
    """Return a list of problems; empty means the dataset is consistent."""
    problems: list[str] = []
    workers = {w["id"]: w for w in data["workers"]}
    as_of = date.fromisoformat(data["meta"]["as_of"])
    planted_pay = set(data["ground_truth"]["pay_outliers"])

    roots = [w for w in workers.values() if w["manager_id"] is None]
    if len(roots) != 1:
        problems.append(f"expected one root of the org tree, found {len(roots)}")
    for w in workers.values():
        wid = w["id"]
        seen, cur = {wid}, w
        while cur["manager_id"]:
            if cur["manager_id"] not in workers:
                problems.append(f"{wid}: manager {cur['manager_id']} does not exist")
                break
            cur = workers[cur["manager_id"]]
            if cur["id"] in seen:
                problems.append(f"{wid}: management cycle")
                break
            seen.add(cur["id"])
        if w["manager_id"] and workers.get(w["manager_id"], w)["job_level"] <= w["job_level"]:
            problems.append(f"{wid}: manager is not senior to report")
        dob, hire = date.fromisoformat(w["date_of_birth"]), date.fromisoformat(w["hire_date"])
        if (hire - dob).days < 18 * 365:
            problems.append(f"{wid}: hired before age 18")
        if hire > as_of:
            problems.append(f"{wid}: hire date in the future")
        if not ids.is_valid_iban(w["bank_account"]["iban"]):
            problems.append(f"{wid}: invalid IBAN")
        nid = w["national_id"]
        if not ids.NATIONAL_ID[nid["country"]][1](nid["value"]):
            problems.append(f"{wid}: invalid {nid['type']}")
        comp = w["compensation"]
        in_band = comp["band"]["min"] <= comp["base_salary"] <= comp["band"]["max"]
        if in_band == (wid in planted_pay):
            problems.append(f"{wid}: salary band position disagrees with ground truth")
        t = w["time_off"]
        if t["balance_days"] != t["allowance_days"] + t["carried_over_days"] - t["taken_days"]:
            problems.append(f"{wid}: leave balance does not add up")

    spans = Counter(w["manager_id"] for w in workers.values() if w["manager_id"])
    for mid, n in spans.items():
        if n > 12:
            problems.append(f"{mid}: span of control {n} > 12")
    emails = Counter(w["work_email"] for w in workers.values())
    problems += [f"duplicate work email {e}" for e, n in emails.items() if n > 1]

    for r in data["expense_reports"]:
        owner = workers.get(r["worker_id"])
        if owner is None:
            problems.append(f"{r['id']}: unknown worker")
            continue
        expected = owner["manager_id"] or r["approver_id"]
        if r["approver_id"] != expected:
            problems.append(f"{r['id']}: approver is not the submitter's manager")
        if round(sum(x["amount"] for x in r["lines"]), 2) != r["total"]:
            problems.append(f"{r['id']}: total does not equal sum of lines")
        if r["status"] != "Draft" and not r["submitted_on"]:
            problems.append(f"{r['id']}: {r['status']} without submission date")
    return problems


def summary(data: dict) -> dict:
    w = data["workers"]
    by_level: dict[int, list[float]] = {}
    for x in w:
        by_level.setdefault(x["job_level"], []).append(x["compensation"]["base_salary"])
    spans = Counter(x["manager_id"] for x in w if x["manager_id"])
    reports = data["expense_reports"]
    gt = data["ground_truth"]
    return {
        "workers": len(w),
        "by_country": dict(Counter(x["country"] for x in w).most_common()),
        "by_department": dict(Counter(x["department"] for x in w).most_common()),
        "median_salary_by_level": {k: statistics.median(v) for k, v in sorted(by_level.items())},
        "managers": len(spans),
        "median_span_of_control": statistics.median(spans.values()),
        "open_positions": sum(p["status"] == "Open" for p in data["positions"]),
        "expense_reports": len(reports),
        "expense_lines": sum(len(r["lines"]) for r in reports),
        "reports_by_status": dict(Counter(r["status"] for r in reports).most_common()),
        "planted_policy_violations": dict(Counter(v["rule"] for v in gt["policy_violations"])),
        "planted_pay_outliers": len(gt["pay_outliers"]),
        "personas": data["personas"],
    }
