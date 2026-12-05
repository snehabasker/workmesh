"""PII detection tuned for European HR & Finance text.

Three kinds of evidence, combined:
* format + checksum - IBAN (mod-97), BSN (11-proef), Steuer-ID (MOD 11,10), NIR (mod-97 key),
  PPSN / DNI (mod-23 letters), payment cards (Luhn). A nine-digit order number that fails the
  11-proef is *not* a BSN; this is most of the precision.
* context - a date is a date of birth only near "born / DOB / geboren / né"; bare digits become a
  phone number when they look like one *or* follow "call / tel / mobile / bel".
* gazetteer - names and home streets of the tenant's own people. In an enterprise you know
  whose data you hold; matching that list beats a generic NER model on recall for exactly the
  names that matter, and it runs offline.

Overlaps are resolved longest-span-first, then by type priority.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

from workmesh import ids

PRIORITY = {"IBAN": 9, "CREDIT_CARD": 8, "NATIONAL_ID": 7, "EMAIL": 6, "PHONE": 5,
            "DATE_OF_BIRTH": 4, "ADDRESS": 3, "PERSON": 2}


@dataclass(frozen=True)
class Entity:
    type: str
    start: int
    end: int
    text: str
    score: float
    detail: str = ""


EMAIL = re.compile(r"(?<![\w.+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]){10,30}\b", re.IGNORECASE)
CARD = re.compile(r"(?<![\d-])[3-6]\d{3}(?:[ -]?\d){9,15}(?![\d-])")
NID_PATTERNS = [
    ("BSN", re.compile(r"(?<!\d)(?<!\d\.)\d{4}\.?\d{2}\.?\d{3}(?!\d)(?!\.\d)"),
     ids.is_valid_bsn),
    ("STEUER_ID", re.compile(r"(?<!\d)[1-9]\d{10}(?!\d)"), ids.is_valid_steuer_id),
    ("NIR", re.compile(r"(?<!\d)[12](?: ?\d){14}(?!\d)"), ids.is_valid_nir),
    ("PPSN", re.compile(r"(?<![\w])\d{7}[A-W](?![\w])"), ids.is_valid_ppsn),
    ("DNI", re.compile(r"(?<![\w])\d{8}-?[A-Z](?![\w])"), ids.is_valid_dni),
]
NID_CONTEXT = re.compile(r"(?i)\b(bsn|burgerservicenummer|sofi|steuer-?id|steueridentifikations"
                         r"|nir|s[ée]curit[ée] sociale|ppsn?|dni|nif|national id|id number)\b")
PHONE_PREFIXED = re.compile(
    r"(?<![\w+])(?:\+|00)\d{1,3}(?:[\s.\-/]?\(?\d+\)?){2,6}(?![\w])"
    r"|(?<![\w+])\(?0\d{1,4}\)?(?:[\s.\-/]?\d{2,4}){2,4}(?![\w])")
PHONE_BARE = re.compile(r"(?<![\w+])\d{3}(?:[\s.\-]?\d{2,3}){2,3}(?![\w])")
PHONE_CONTEXT = re.compile(r"(?i)\b(call|tel|phone|mobile|mob|cell|bel|telefon|t[ée]l[ée]phone|"
                           r"m[óo]vil|whatsapp|reach me( at| on)?)\b[\s:.]*$")
DATE = re.compile(r"\b(?:\d{4}-\d{2}-\d{2}|\d{1,2}[./-]\d{1,2}[./-]\d{4})\b")
GREETING = re.compile(r"(?i)\b(thanks|thank you|hi|hello|dear|beste|hallo|liebe[rs]?|"
                      r"bonjour|cher|ch[èe]re|hola|querid[oa]|gracias|merci|danke|bedankt)"
                      r"[\s,]+$")
# Unknown (external) people: capitalised words after a relation word. A heuristic, scored low;
# the honest fix for names outside the directory is an NER model (see docs/pii-gdpr.md).
_CAP = r"[A-ZÀ-Ý][a-zà-ÿ']+(?:-[A-ZÀ-Ý]?[a-zà-ÿ']+)*"
RELATION_NAME = re.compile(
    r"\b(?:with|met|mit|avec|con|by|from|contact|cc) "
    rf"({_CAP} (?:(?:van|de|der|den|von|la|le|del|da|di|du) )*{_CAP}(?: {_CAP})?)")
FIRST_NAME_TOKEN = re.compile(rf"\b{_CAP}\b")
DOB_CONTEXT = re.compile(r"(?i)\b(born|birth|dob|d\.o\.b|geboren|geboortedatum|n[ée]e?|"
                         r"nacid[oa]|fecha de nacimiento|date de naissance)\b")


def _digits(s: str) -> int:
    return sum(c.isdigit() for c in s)


def _iban_end(candidate: str) -> int:
    """Length of the valid IBAN at the start of `candidate`, or 0. The pattern is greedy and
    case-insensitive, so it can run into the next word; the country's IBAN length says where
    the account number really ends."""
    want = ids.IBAN_LENGTH.get(candidate[:2].upper())
    if want is None:
        return len(candidate) if ids.is_valid_iban(candidate) else 0
    n = 0
    for i, c in enumerate(candidate):
        n += c != " "
        if n == want:
            return i + 1 if ids.is_valid_iban(candidate[:i + 1]) else 0
    return 0


class PIIDetector:
    def __init__(self, names: Iterable[str] = (), streets: Iterable[str] = (),
                 threshold: float = 0.5) -> None:
        self.threshold = threshold
        names = list(names)
        self._names = self._alternation(names, min_len=5)
        self._streets = self._alternation(streets, min_len=6)
        self._first_names = {n.split()[0] for n in names if n.split()}

    @staticmethod
    def _alternation(items: Iterable[str], min_len: int) -> re.Pattern | None:
        uniq = sorted({i.strip() for i in items if len(i.strip()) >= min_len}, key=len,
                      reverse=True)
        if not uniq:
            return None
        return re.compile(r"(?<!\w)(?:" + "|".join(map(re.escape, uniq)) + r")(?!\w)",
                          re.IGNORECASE)

    @classmethod
    def for_tenant(cls, workers: Iterable[dict], **kw) -> PIIDetector:
        names, streets = [], []
        for w in workers:
            first, last = w["legal_name"]["first"], w["legal_name"]["last"]
            names += [f"{first} {last}", f"{w.get('preferred_name', first)} {last}"]
            if "home_address" in w:
                streets.append(w["home_address"]["street"])
        return cls(names, streets, **kw)

    def detect(self, text: str) -> list[Entity]:
        found: list[Entity] = []
        add = found.append
        for m in EMAIL.finditer(text):
            add(Entity("EMAIL", m.start(), m.end(), m.group(), 0.95))
        for m in IBAN.finditer(text):
            end = _iban_end(m.group())
            if end:
                add(Entity("IBAN", m.start(), m.start() + end, m.group()[:end], 0.99))
        for m in CARD.finditer(text):
            if ids.luhn_ok(m.group()):
                add(Entity("CREDIT_CARD", m.start(), m.end(), m.group(), 0.9))
        for kind, pat, valid in NID_PATTERNS:
            for m in pat.finditer(text):
                if valid(m.group()):
                    ctx = NID_CONTEXT.search(text[max(0, m.start() - 30):m.start()])
                    add(Entity("NATIONAL_ID", m.start(), m.end(), m.group(),
                               0.95 if ctx else 0.6, kind))
        for m in PHONE_PREFIXED.finditer(text):
            if 8 <= _digits(m.group()) <= 15:
                add(Entity("PHONE", m.start(), m.end(), m.group().strip(), 0.8))
        for m in PHONE_BARE.finditer(text):
            if 9 <= _digits(m.group()) <= 12 and PHONE_CONTEXT.search(
                    text[max(0, m.start() - 25):m.start()]):
                add(Entity("PHONE", m.start(), m.end(), m.group(), 0.7))
        for m in DATE.finditer(text):
            if DOB_CONTEXT.search(text[max(0, m.start() - 30):m.start()]):
                add(Entity("DATE_OF_BIRTH", m.start(), m.end(), m.group(), 0.85))
        if self._names:
            for m in self._names.finditer(text):
                add(Entity("PERSON", m.start(), m.end(), m.group(), 0.9))
        for m in RELATION_NAME.finditer(text):
            add(Entity("PERSON", m.start(1), m.end(1), m.group(1), 0.55, "heuristic"))
        for m in FIRST_NAME_TOKEN.finditer(text):
            if m.group() in self._first_names and GREETING.search(text[max(0, m.start() - 15):
                                                                       m.start()]):
                add(Entity("PERSON", m.start(), m.end(), m.group(), 0.7, "first name"))
        if self._streets:
            for m in self._streets.finditer(text):
                add(Entity("ADDRESS", m.start(), m.end(), m.group(), 0.9))
        return self._resolve([e for e in found if e.score >= self.threshold])

    @staticmethod
    def _resolve(entities: list[Entity]) -> list[Entity]:
        ranked = sorted(entities, key=lambda e: (-(e.end - e.start), -PRIORITY[e.type],
                                                 e.start))
        taken: list[Entity] = []
        for e in ranked:
            if all(e.end <= t.start or e.start >= t.end for t in taken):
                taken.append(e)
        return sorted(taken, key=lambda e: e.start)

    def contains_pii(self, text: str) -> bool:
        return bool(self.detect(text))
