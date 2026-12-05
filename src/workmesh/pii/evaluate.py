"""Labelled PII corpus from the synthetic tenant, and span-level scoring of the detector.

Sentences are what HR/Finance free text actually looks like (expense memos, ticket notes,
emails) in five languages, built from real tenant values so the gold spans are exact. A third
of them are hard negatives: numbers that *look* like identifiers but fail the checksum, dates
that are not birth dates, references and amounts.
"""

from __future__ import annotations

import random
from collections import Counter
from dataclasses import dataclass

from workmesh import ids
from workmesh.pii.detect import PIIDetector


@dataclass
class Example:
    text: str
    spans: list[tuple[int, int, str]]  # (start, end, type)


def _build(parts: list[str | tuple[str, str]]) -> Example:
    text, spans = "", []
    for p in parts:
        if isinstance(p, tuple):
            kind, value = p
            spans.append((len(text), len(text) + len(value), kind))
            text += value
        else:
            text += p
    return Example(text, spans)


def _bad_checksum(valid: str, ok) -> str:
    rng = random.Random(valid)
    for _ in range(50):
        i = rng.randrange(len(valid))
        if valid[i].isdigit():
            cand = valid[:i] + str((int(valid[i]) + rng.randint(1, 9)) % 10) + valid[i + 1:]
            if not ok(cand):
                return cand
    return valid[:-1] + ("0" if valid[-1] != "0" else "1")


def build_corpus(workers: list[dict], n: int = 600, seed: int = 11) -> list[Example]:
    rng = random.Random(seed)
    out: list[Example] = []
    for _ in range(n):
        w, other = rng.choice(workers), rng.choice(workers)
        name = f"{w['legal_name']['first']} {w['legal_name']['last']}"
        oname = f"{other['legal_name']['first']} {other['legal_name']['last']}"
        nid = w["national_id"]
        iban = w["bank_account"]["iban"]
        iban_txt = ids.format_iban(iban) if rng.random() < 0.5 else iban
        validator = ids.NATIONAL_ID[nid["country"]][1]
        label = {"BSN": "BSN", "STEUER_ID": "Steuer-ID", "NIR": "numéro de sécurité sociale",
                 "PPSN": "PPS number", "DNI": "DNI"}[nid["type"]]
        k = rng.randrange(16)
        ex = {
            0: lambda: _build(["Please reimburse to ", ("IBAN", iban_txt), " asap, thanks."]),
            1: lambda: _build([f"My {label} is ", ("NATIONAL_ID", nid["value"]), "."]),
            2: lambda: _build(["Updated payroll record ", ("NATIONAL_ID", nid["value"]),
                               " on file."]),
            3: lambda: _build(["Call me on ", ("PHONE", w["phone"]), " if anything is unclear."]),
            4: lambda: _build(["Send the contract to ", ("EMAIL", w["personal_email"]),
                               " please."]),
            5: lambda: _build([("PERSON", name), " was born on ",
                               ("DATE_OF_BIRTH", w["date_of_birth"]), "."]),
            6: lambda: _build(["New home address: ", ("ADDRESS", w["home_address"]["street"]),
                               ", ", w["home_address"]["city"], "."]),
            7: lambda: _build(["Dinner with ", ("PERSON", oname), " and the client team."]),
            8: lambda: _build(["Bitte überweisen an ", ("IBAN", iban_txt), ", Gruß ",
                               ("PERSON", name)]),
            9: lambda: _build(["Bel ", ("PHONE", w["phone"]), " of mail ",
                               ("EMAIL", w["work_email"])]),
            # --- hard negatives -------------------------------------------------------------
            10: lambda: _build([f"Order {_bad_checksum(ids.make_bsn(rng), ids.is_valid_bsn)}"
                                " shipped on 2026-11-03."]),
            11: lambda: _build([f"Invoice ref {_bad_checksum(iban, ids.is_valid_iban)} "
                                "is not ours."]),
            12: lambda: _build(["Workshop on 2026-11-03, room 3.14, ticket #48213."]),
            13: lambda: _build(["Cost center CC-ENG-004 budget 120000 for 2027."]),
            14: lambda: _build(["Card ref 4111 1111 1111 1112 was declined (test)."]),
            15: lambda: _build([f"Approved {rng.randint(2, 9)} reports totalling "
                                f"€{rng.randint(300, 4000)}.{rng.randint(10, 99)} for "
                                f"{_bad_checksum(nid['value'], validator)}."]),
        }[k]()
        out.append(ex)
    return out


def score(detector: PIIDetector, corpus: list[Example]) -> dict:
    tp: Counter = Counter()
    fp: Counter = Counter()
    fn: Counter = Counter()
    misses, false_alarms = [], []
    gold_chars = covered_chars = 0
    for ex in corpus:
        gold = set(ex.spans)
        pred = {(e.start, e.end, e.type) for e in detector.detect(ex.text)}
        masked = {i for s, e, _ in pred for i in range(s, e)}
        for s, e, _ in gold:
            gold_chars += e - s
            covered_chars += sum(i in masked for i in range(s, e))
        for s in pred & gold:
            tp[s[2]] += 1
        for s in pred - gold:
            fp[s[2]] += 1
            false_alarms.append((ex.text, ex.text[s[0]:s[1]], s[2]))
        for s in gold - pred:
            fn[s[2]] += 1
            misses.append((ex.text, ex.text[s[0]:s[1]], s[2]))
    per_type = {}
    for t in sorted(set(tp) | set(fp) | set(fn)):
        p = tp[t] / (tp[t] + fp[t]) if tp[t] + fp[t] else 1.0
        r = tp[t] / (tp[t] + fn[t]) if tp[t] + fn[t] else 1.0
        per_type[t] = {"precision": round(p, 3), "recall": round(r, 3), "tp": tp[t],
                       "fp": fp[t], "fn": fn[t]}
    T, F, N = sum(tp.values()), sum(fp.values()), sum(fn.values())
    return {"examples": len(corpus), "per_type": per_type,
            "micro": {"precision": round(T / (T + F), 3) if T + F else 1.0,
                      "recall": round(T / (T + N), 3) if T + N else 1.0},
            # privacy view: share of PII characters masked, whatever type they were given
            "pii_chars_masked": round(covered_chars / gold_chars, 3) if gold_chars else 1.0,
            "misses": misses[:20], "false_alarms": false_alarms[:20]}


def build_hard_corpus(workers: list[dict], n: int = 200, seed: int = 13) -> list[Example]:
    """Out-of-distribution cases the detector is *expected* to struggle with - reported
    separately so the in-distribution number is never mistaken for real-world recall."""
    from faker import Faker

    fake = Faker(["nl_NL", "de_DE", "fr_FR", "es_ES"])
    fake.seed_instance(seed)
    rng = random.Random(seed)
    out = []
    for _ in range(n):
        w = rng.choice(workers)
        name = f"{w['legal_name']['first']} {w['legal_name']['last']}"
        k = rng.randrange(5)
        if k == 0:  # an external person: not in the tenant gazetteer
            out.append(_build(["Lunch with ", ("PERSON", fake.name()), " from the supplier."]))
        elif k == 1:  # names in capitals (signatures, scanned forms)
            out.append(_build(["Approved by ", ("PERSON", name.upper()), "."]))
        elif k == 2:  # lowercase IBAN pasted from a banking app
            out.append(_build(["iban: ", ("IBAN", w["bank_account"]["iban"].lower())]))
        elif k == 3:  # phone digits only, no prefix, no context word
            digits = "".join(c for c in w["phone"] if c.isdigit())[-9:]
            out.append(_build(["ok ", ("PHONE", digits), " thx"]))
        else:  # first name only
            out.append(_build(["Thanks ", ("PERSON", w["legal_name"]["first"]), "!"]))
    return out
