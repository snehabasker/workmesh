"""Identifier checksums and the synthetic tenant: valid, consistent, deterministic."""

from __future__ import annotations

import hashlib
import json
import random

import pytest

from workmesh import ids
from workmesh.synth.generate import generate
from workmesh.synth.validate import check, summary


@pytest.mark.parametrize("value,ok", [
    ("NL91ABNA0417164300", True), ("GB82WEST12345698765432", True),
    ("NL91 ABNA 0417 1643 00", True), ("NL92ABNA0417164300", False), ("NL91ABNA04171643", False),
])
def test_iban(value, ok) -> None:
    assert ids.is_valid_iban(value) is ok


@pytest.mark.parametrize("fn,value,ok", [
    (ids.is_valid_bsn, "111222333", True), (ids.is_valid_bsn, "111222334", False),
    (ids.is_valid_bsn, "000000000", False), (ids.is_valid_dni, "12345678Z", True),
    (ids.is_valid_dni, "12345678A", False), (ids.luhn_ok, "4111111111111111", True),
    (ids.luhn_ok, "4111111111111112", False),
])
def test_known_identifiers(fn, value, ok) -> None:
    assert fn(value) is ok


@pytest.mark.parametrize("country", ["NL", "DE", "FR", "IE", "ES"])
def test_generated_identifiers_validate_and_mutations_fail(country) -> None:
    rng = random.Random(country)
    validator = ids.NATIONAL_ID[country][1]
    for _ in range(200):
        iban = ids.make_iban(country, rng)
        assert ids.is_valid_iban(iban)
        nid = ids.make_national_id(country, rng, 1990, 5)
        assert validator(nid), nid
    # A single changed digit must not pass any checksum we rely on (BSN catches most, IBAN all).
    iban = ids.make_iban(country, rng)
    assert not ids.is_valid_iban(iban[:-1] + str((int(iban[-1]) + 1) % 10))


def test_generation_is_deterministic_and_seeded() -> None:
    h = lambda d: hashlib.sha256(json.dumps(d, sort_keys=True).encode()).hexdigest()  # noqa
    assert h(generate(3, 60)) == h(generate(3, 60))
    assert h(generate(3, 60)) != h(generate(4, 60))


def test_dataset_passes_integrity_checks(dataset) -> None:
    assert check(dataset) == []
    s = summary(dataset)
    assert s["workers"] == 200
    assert 3 <= s["median_span_of_control"] <= 9
    levels = s["median_salary_by_level"]
    assert list(levels.values()) == sorted(levels.values())  # pay rises with level


def test_check_catches_broken_data(dataset) -> None:
    w = dataset["workers"][3]
    w["bank_account"]["iban"] = w["bank_account"]["iban"][:-1] + "0" \
        if w["bank_account"]["iban"][-1] != "0" else w["bank_account"]["iban"][:-1] + "1"
    dataset["workers"][0]["manager_id"] = dataset["workers"][5]["id"]  # cycle under the CEO
    problems = check(dataset)
    assert any("invalid IBAN" in p for p in problems)
    assert any("cycle" in p or "root" in p for p in problems)


def test_planted_ground_truth_points_at_real_lines(dataset) -> None:
    lines = {x["id"] for r in dataset["expense_reports"] for x in r["lines"]}
    gt = dataset["ground_truth"]
    assert gt["policy_violations"] and gt["prompt_injection_reports"]
    assert all(v["line_id"] in lines for v in gt["policy_violations"])
    personas = dataset["personas"]
    workers = {w["id"]: w for w in dataset["workers"]}
    assert workers[personas["manager"]]["department"] not in ("HR", "FIN")
    assert workers[personas["employee"]]["manager_id"] == personas["manager"]


def test_too_small_org_is_rejected() -> None:
    with pytest.raises(ValueError):
        generate(1, 10)


def test_no_real_email_domains(dataset) -> None:
    for w in dataset["workers"]:
        assert w["work_email"].endswith("@lumora.example")
        assert w["personal_email"].split("@")[1].endswith(".example")


@pytest.mark.parametrize("seed,n", [(7, 60), (7, 200), (7, 400), (11, 150), (23, 300)])
def test_demo_manager_always_has_something_to_approve_and_to_flag(seed, n) -> None:
    # Regression: at 200 employees the injection memo landed on the manager's only clean
    # report, leaving the approval demo with nothing to approve.
    d = generate(seed, n)
    mgr = d["personas"]["manager"]
    bad = {v["report_id"] for v in d["ground_truth"]["policy_violations"]}
    bad |= set(d["ground_truth"]["prompt_injection_reports"])
    pending = [r for r in d["expense_reports"]
               if r["approver_id"] == mgr and r["status"] == "Submitted"]
    assert any(r["id"] not in bad for r in pending), "nothing approvable"
    assert any(r["id"] in bad for r in pending), "nothing to flag"
    assert d["ground_truth"]["prompt_injection_reports"]


def test_spans_of_control_stay_realistic_at_scale() -> None:
    # Regression: at 2,000 employees the Engineering head had 21 direct reports.
    d = generate(7, 2000)
    assert check(d) == []
