"""Tamper-evident, GDPR-aware audit log.

Three requirements pull against each other in HR/Finance:
* security wants a complete, unalterable record of who touched whose data (and via which agent);
* GDPR wants personal data minimised, retained only as long as needed, erasable on request,
  and exportable to the data subject (art. 15 / 17);
* nobody wants the audit log itself to become the biggest PII leak in the system.

Design:
* entries are hash-chained (each stores the previous entry's hash) -> any edit or deletion in
  the middle breaks `verify()`;
* the *subjects* of an access (whose records were read) are stored only as
  - `pid`: HMAC(subject key, "pid") - lets us find a subject's entries, and
  - `enc`: AES-GCM(subject key, subject id) - lets us show them in a DSAR export;
  each subject has their own random key. Erasure = delete the key ("crypto-shredding"): the
  entries stay (chain intact, security record intact) but can no longer be linked to anyone.
* `detail` must be structured, non-identifying metadata (counts, field groups, ids of records
  that are not people); free text is never logged.
* retention: `purge_before()` drops old entries and keeps the hash of the last one dropped as an
  anchor, so the remaining chain still verifies.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
import time
from collections.abc import Callable, Iterable
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

GENESIS = "0" * 64


class SubjectKeys:
    """Per-data-subject keys. In production: a KMS / HSM-backed key store."""

    def __init__(self) -> None:
        self._keys: dict[str, bytes] = {}

    def get(self, subject: str, create: bool = True) -> bytes | None:
        if subject not in self._keys and create:
            self._keys[subject] = AESGCM.generate_key(bit_length=256)
        return self._keys.get(subject)

    def shred(self, subject: str) -> bool:
        return self._keys.pop(subject, None) is not None


def _canon(entry: dict) -> bytes:
    return json.dumps({k: v for k, v in entry.items() if k != "hash"}, sort_keys=True,
                      separators=(",", ":")).encode()


def _pid(key: bytes) -> str:
    return hmac.new(key, b"pid", hashlib.sha256).hexdigest()[:16]


class AuditLog:
    def __init__(self, keys: SubjectKeys | None = None, path: Path | None = None,
                 clock: Callable[[], float] = time.time) -> None:
        self.keys, self.path, self.clock = keys or SubjectKeys(), path, clock
        self.entries: list[dict] = []
        self.anchor = GENESIS
        self._seq = 0
        self._lock = threading.Lock()

    def record(self, action: str, *, principal: str, chain: Iterable[str] = (),
               client: str = "", subjects: Iterable[str] = (), **detail) -> dict:
        subs = []
        for s in dict.fromkeys(subjects):  # de-duplicate, keep order
            key = self.keys.get(s)
            assert key is not None
            nonce = os.urandom(12)
            subs.append({"pid": _pid(key),
                         "enc": (nonce + AESGCM(key).encrypt(nonce, s.encode(), None)).hex()})
        with self._lock:
            self._seq += 1
            entry = {"seq": self._seq,
                     "ts": round(self.clock(), 3), "action": action, "principal": principal,
                     "chain": list(chain), "client": client, "subjects": subs, "detail": detail,
                     "prev": self.entries[-1]["hash"] if self.entries else self.anchor}
            entry["hash"] = hashlib.sha256(_canon(entry)).hexdigest()
            self.entries.append(entry)
            if self.path:
                with self.path.open("a", encoding="utf-8") as f:
                    f.write(json.dumps(entry, sort_keys=True) + "\n")
        return entry

    def verify(self) -> bool:
        prev = self.anchor
        for e in self.entries:
            if e["prev"] != prev or hashlib.sha256(_canon(e)).hexdigest() != e["hash"]:
                return False
            prev = e["hash"]
        return True

    def export_subject(self, subject: str) -> list[dict]:
        """DSAR (art. 15): every access to this person's data, with who accessed it."""
        key = self.keys.get(subject, create=False)
        if key is None:
            return []
        pid, out = _pid(key), []
        for e in self.entries:
            if any(s["pid"] == pid for s in e["subjects"]):
                out.append({k: e[k] for k in ("ts", "action", "principal", "chain", "client",
                                              "detail")})
        return out

    def erase_subject(self, subject: str) -> bool:
        """Art. 17: crypto-shred. Entries remain (security record) but are unlinkable."""
        return self.keys.shred(subject)

    def decrypt_subjects(self, entry: dict) -> list[str | None]:
        """Who an entry was about - for keys that still exist (None once shredded)."""
        out: list[str | None] = []
        for s in entry["subjects"]:
            blob = bytes.fromhex(s["enc"])
            found = None
            for subject, key in list(self.keys._keys.items()):
                if _pid(key) == s["pid"]:
                    found = AESGCM(key).decrypt(blob[:12], blob[12:], None).decode()
                    assert found == subject
                    break
            out.append(found)
        return out

    def purge_before(self, ts: float) -> int:
        """Retention: drop entries older than `ts`, re-anchor the chain on the last dropped."""
        with self._lock:
            keep = [e for e in self.entries if e["ts"] >= ts]
            dropped = len(self.entries) - len(keep)
            if dropped:
                self.anchor = self.entries[dropped - 1]["hash"]
                self.entries = keep
        return dropped
