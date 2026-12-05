"""PII detection, masking, minimisation, log scrubbing and the GDPR audit log."""

from __future__ import annotations

import logging

import pytest

from workmesh.pii.audit import AuditLog
from workmesh.pii.detect import PIIDetector
from workmesh.pii.evaluate import build_corpus, build_hard_corpus, score
from workmesh.pii.logfilter import PIIRedactingFilter
from workmesh.pii.mask import Pseudonymizer, partial, redact
from workmesh.pii.minimize import minimize
from workmesh.tenant.security import CLASSIFICATION, FIELD_GROUPS


@pytest.fixture(scope="module")
def det(_dataset) -> PIIDetector:
    return PIIDetector.for_tenant(_dataset["workers"])


def types(det, text) -> list[tuple[str, str]]:
    return [(e.type, e.text) for e in det.detect(text)]


def test_checksums_separate_identifiers_from_lookalikes(det) -> None:
    assert types(det, "BSN 111222333.") == [("NATIONAL_ID", "111222333")]
    assert types(det, "Order 111222334 shipped") == []  # fails the 11-proef
    assert types(det, "pay NL91ABNA0417164300 now") == [("IBAN", "NL91ABNA0417164300")]
    assert types(det, "ref NL92ABNA0417164300") == []  # bad IBAN check digits
    assert types(det, "card 4111 1111 1111 1112") == []  # fails Luhn


def test_iban_does_not_swallow_the_next_word(det) -> None:
    # Regression: case-insensitive matching ran into " asap" and the checksum then failed.
    assert types(det, "to nl91abna0417164300 asap") == [("IBAN", "nl91abna0417164300")]


def test_dates_are_birth_dates_only_in_context(det) -> None:
    assert types(det, "Workshop on 1990-04-02") == []
    assert types(det, "born 1990-04-02") == [("DATE_OF_BIRTH", "1990-04-02")]


def test_detector_quality_floors(_dataset, det) -> None:
    ind = score(det, build_corpus(_dataset["workers"], n=400))
    assert ind["micro"]["precision"] >= 0.98 and ind["micro"]["recall"] >= 0.98
    hard = score(det, build_hard_corpus(_dataset["workers"], n=200))
    # Out-of-distribution cases are reported, with a floor so regressions show up.
    assert hard["micro"]["precision"] >= 0.9 and hard["pii_chars_masked"] >= 0.75


def test_no_false_alarms_on_ordinary_expense_memos(_dataset, det) -> None:
    from workmesh.synth.generate import BENIGN_MEMOS

    for memos in BENIGN_MEMOS.values():
        for m in memos:
            assert det.detect(m) == [], m


def test_pseudonyms_are_stable_and_rehydrate_by_type(det, _dataset) -> None:
    w = _dataset["workers"][7]
    name = f"{w['legal_name']['first']} {w['legal_name']['last']}"
    text = f"Dinner with {name}, pay {w['bank_account']['iban']}"
    ps = Pseudonymizer(det, key=b"k" * 32)
    masked = ps.mask(text)
    assert name not in masked and w["bank_account"]["iban"] not in masked
    assert ps.mask(text) == masked  # stable within a session
    assert Pseudonymizer(det, key=b"j" * 32).mask(text) != masked  # unlinkable across keys
    assert ps.rehydrate(masked) == text
    partly = ps.rehydrate(masked, allow={"PERSON"})
    assert name in partly and "[IBAN]" in partly and w["bank_account"]["iban"] not in partly


def test_minimize_projects_by_purpose_and_fails_closed(det) -> None:
    ps = Pseudonymizer(det)
    rows = [{"Report_ID": "ER-1", "Worker": "Jan Jansen", "Amount": 10, "IBAN": "x",
             "Memo": "call +31 6 12345678"}]
    out = minimize(rows, "expense_audit", ps)[0]
    assert "IBAN" not in out and out["Amount"] == 10
    assert out["Worker"].startswith("<PERSON_") and "12345678" not in out["Memo"]
    with pytest.raises(KeyError):
        minimize(rows, "marketing_analytics", ps)


def test_every_worker_field_is_classified(_dataset) -> None:
    classified = {f for g in FIELD_GROUPS.values() for f in g}
    assert set(_dataset["workers"][0]) <= classified
    assert set(FIELD_GROUPS) == set(CLASSIFICATION)


def test_log_filter_scrubs_message_args_and_exceptions(det, caplog) -> None:
    logger = logging.getLogger("workmesh.test.pii")
    logger.addFilter(PIIRedactingFilter(det))
    with caplog.at_level(logging.INFO, logger="workmesh.test.pii"):
        logger.info("refund to %s", "NL91ABNA0417164300")
        try:
            raise ValueError("bad BSN 111222333")
        except ValueError:
            logger.exception("failed")
    text = caplog.text + "".join(r.exc_text or "" for r in caplog.records)
    assert "NL91ABNA0417164300" not in text and "111222333" not in text
    assert "[IBAN]" in text and "[NATIONAL_ID]" in text


def test_partial_masks_for_display() -> None:
    assert partial("IBAN", "NL91ABNA0417164300").endswith("00")
    assert partial("EMAIL", "kevin@lumora.example") == "k***@lumora.example"
    assert redact("x", PIIDetector()) == "x"


# --- audit log --------------------------------------------------------------------------------

def test_audit_chain_detects_tampering() -> None:
    log = AuditLog()
    for i in range(5):
        log.record("read", principal="E1", subjects=[f"E{i}"], count=i)
    assert log.verify()
    log.entries[2]["detail"]["count"] = 99
    assert not log.verify()


def test_audit_deletion_in_the_middle_is_detected() -> None:
    log = AuditLog()
    for _i in range(4):
        log.record("read", principal="E1", subjects=["E2"])
    del log.entries[1]
    assert not log.verify()


def test_dsar_export_and_crypto_shredding() -> None:
    log = AuditLog()
    log.record("read", principal="E1", chain=["hr-agent"], subjects=["E2", "E3"])
    log.record("read", principal="E1", subjects=["E3"])
    assert len(log.export_subject("E3")) == 2 and len(log.export_subject("E2")) == 1
    assert "E3" not in str(log.entries)
    assert log.erase_subject("E3")
    assert log.export_subject("E3") == []
    assert log.decrypt_subjects(log.entries[0]) == ["E2", None]
    assert log.verify()  # erasure does not break the security record


def test_retention_purge_reanchors_the_chain() -> None:
    t = [0.0]
    log = AuditLog(clock=lambda: t[0])
    for i in range(6):
        t[0] = float(i)
        log.record("read", principal="E1", subjects=["E2"])
    assert log.purge_before(3.0) == 3
    assert len(log.entries) == 3 and log.verify()
    seq = log.record("read", principal="E1")["seq"]
    assert seq == 7
