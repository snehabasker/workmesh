"""Masking strategies.

* `Pseudonymizer` - replaces each value with a stable token like `<PERSON_3f9a1c>` (HMAC of
  type + value under a per-session key). The LLM can still reason ("<PERSON_3f9a1c> has two
  violations") without ever seeing the person; `rehydrate` puts real values back in the answer
  for the recipient who is entitled to them. The vault lives in memory for one request only.
* `redact` - replaces with the bare type, `[IBAN]`; for logs and anything persisted.
* `partial` - human-friendly display masking: `NL** **** **** **** 34`, `k***@lumora.example`.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
from collections.abc import Iterable

from workmesh.pii.detect import Entity, PIIDetector

TOKEN = re.compile(r"<([A-Z_]+)_([0-9a-f]{6})>")


class Pseudonymizer:
    def __init__(self, detector: PIIDetector, key: bytes | None = None) -> None:
        self.detector = detector
        self.key = key or os.urandom(32)
        self.vault: dict[str, str] = {}

    def token(self, kind: str, value: str) -> str:
        norm = re.sub(r"\s+", " ", value.strip()).casefold()
        digest = hmac.new(self.key, f"{kind}|{norm}".encode(), hashlib.sha256).hexdigest()[:6]
        tok = f"<{kind}_{digest}>"
        self.vault[tok] = value
        return tok

    def mask(self, text: str, entities: Iterable[Entity] | None = None) -> str:
        ents = list(self.detector.detect(text) if entities is None else entities)
        out, pos = [], 0
        for e in ents:
            out.append(text[pos:e.start])
            out.append(self.token(e.type, e.text))
            pos = e.end
        out.append(text[pos:])
        return "".join(out)

    def rehydrate(self, text: str, allow: set[str] | None = None) -> str:
        """Put real values back; `allow` limits which entity types the recipient may see."""
        def sub(m: re.Match) -> str:
            tok = m.group(0)
            if tok in self.vault and (allow is None or m.group(1) in allow):
                return self.vault[tok]
            return tok if tok not in self.vault else f"[{m.group(1)}]"
        return TOKEN.sub(sub, text)


def redact(text: str, detector: PIIDetector) -> str:
    out, pos = [], 0
    for e in detector.detect(text):
        out += [text[pos:e.start], f"[{e.type}]"]
        pos = e.end
    out.append(text[pos:])
    return "".join(out)


def partial(kind: str, value: str) -> str:
    if kind == "IBAN":
        compact = value.replace(" ", "")
        masked = compact[:2] + "*" * (len(compact) - 4) + compact[-2:]
        return " ".join(masked[i:i + 4] for i in range(0, len(masked), 4))
    if kind == "EMAIL":
        local, _, domain = value.partition("@")
        return f"{local[:1]}***@{domain}"
    if kind in ("PHONE", "NATIONAL_ID", "CREDIT_CARD"):
        digits = [c for c in value if c.isalnum()]
        return "*" * (len(digits) - 2) + "".join(digits[-2:])
    return f"[{kind}]"
