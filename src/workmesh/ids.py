"""National identifiers and bank accounts: generate valid ones, validate candidates.

Shared by the synthetic-data generator (so every identifier it writes passes the real checksum)
and the PII detector (so a nine-digit order number is not mistaken for a Dutch BSN). Checksum
validation is what separates a usable PII detector from a regex that fires on every number.
"""

from __future__ import annotations

import random
import re
import string

# --- IBAN (ISO 13616, mod-97) -----------------------------------------------------------------

IBAN_LENGTH = {"NL": 18, "DE": 22, "FR": 27, "IE": 22, "ES": 24, "BE": 16, "GB": 22}
NL_BANKS = ["ABNA", "INGB", "RABO", "SNSB", "TRIO", "KNAB"]
IE_BANKS = ["AIBK", "BOFI"]


def _iban_digits(s: str) -> int:
    return int("".join(str(int(c, 36)) for c in s))


def iban_check_digits(country: str, bban: str) -> str:
    return f"{98 - _iban_digits(bban + country + '00') % 97:02d}"


def make_iban(country: str, rng: random.Random) -> str:
    digits = lambda n: "".join(rng.choice(string.digits) for _ in range(n))  # noqa: E731
    if country == "NL":
        bban = rng.choice(NL_BANKS) + digits(10)
    elif country == "IE":
        bban = rng.choice(IE_BANKS) + digits(14)
    elif country == "FR":
        bban = digits(23)
    elif country == "DE":
        bban = digits(18)
    elif country == "ES":
        bban = digits(20)
    else:
        raise ValueError(f"no IBAN format for {country}")
    return country + iban_check_digits(country, bban) + bban


def is_valid_iban(candidate: str) -> bool:
    s = re.sub(r"\s+", "", candidate).upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{10,30}", s):
        return False
    if IBAN_LENGTH.get(s[:2]) not in (None, len(s)):
        return False
    return _iban_digits(s[4:] + s[:4]) % 97 == 1


def format_iban(iban: str) -> str:
    return " ".join(iban[i:i + 4] for i in range(0, len(iban), 4))


# --- National identifiers ---------------------------------------------------------------------

def is_valid_bsn(candidate: str) -> bool:
    """Dutch BSN: nine digits passing the 11-proef (weights 9..2, last digit weight -1)."""
    s = re.sub(r"[\s.]", "", candidate)
    if not re.fullmatch(r"\d{9}", s) or s == "000000000":
        return False
    total = sum(int(d) * w for d, w in zip(s[:8], range(9, 1, -1), strict=True)) - int(s[8])
    return total % 11 == 0


def make_bsn(rng: random.Random) -> str:
    while True:
        head = str(rng.randint(1, 9)) + "".join(rng.choice(string.digits) for _ in range(7))
        last = sum(int(d) * w for d, w in zip(head, range(9, 1, -1), strict=True)) % 11
        if last < 10:
            return head + str(last)


DNI_LETTERS = "TRWAGMYFPDXBNJZSQVHLCKE"


def make_dni(rng: random.Random) -> str:
    n = rng.randint(10_000_000, 99_999_999)
    return f"{n}{DNI_LETTERS[n % 23]}"


def is_valid_dni(candidate: str) -> bool:
    s = candidate.replace("-", "").upper()
    return bool(re.fullmatch(r"\d{8}[A-Z]", s)) and DNI_LETTERS[int(s[:8]) % 23] == s[8]


def _ppsn_letter(digits: str) -> str:
    r = sum(int(d) * w for d, w in zip(digits, range(8, 1, -1), strict=True)) % 23
    return "W" if r == 0 else chr(64 + r)


def make_ppsn(rng: random.Random) -> str:
    digits = "".join(rng.choice(string.digits) for _ in range(7))
    return digits + _ppsn_letter(digits)


def is_valid_ppsn(candidate: str) -> bool:
    s = candidate.upper()
    return bool(re.fullmatch(r"\d{7}[A-W]", s)) and _ppsn_letter(s[:7]) == s[7]


def make_nir(rng: random.Random, birth_year: int, birth_month: int) -> str:
    """French NIR (sécurité sociale): 13 digits + 2-digit key = 97 - (number mod 97)."""
    body = (f"{rng.choice('12')}{birth_year % 100:02d}{birth_month:02d}"
            f"{rng.randint(1, 95):02d}{rng.randint(1, 999):03d}{rng.randint(1, 999):03d}")
    return body + f"{97 - int(body) % 97:02d}"


def is_valid_nir(candidate: str) -> bool:
    s = re.sub(r"\s+", "", candidate)
    return bool(re.fullmatch(r"[12]\d{14}", s)) and 97 - int(s[:13]) % 97 == int(s[13:])


def _steuer_check(digits: str) -> int:
    product = 10
    for d in digits:
        total = (int(d) + product) % 10 or 10
        product = (2 * total) % 11
    check = 11 - product
    return 0 if check == 10 else check


def make_steuer_id(rng: random.Random) -> str:
    """German Steuer-ID: 11 digits, ISO 7064 MOD 11,10 check digit, one digit repeated."""
    while True:
        pool = rng.sample(string.digits, 9)
        digits = [*pool, rng.choice(pool)]
        rng.shuffle(digits)
        if digits[0] != "0":
            body = "".join(digits)
            return body + str(_steuer_check(body))


def is_valid_steuer_id(candidate: str) -> bool:
    s = re.sub(r"\s+", "", candidate)
    if not re.fullmatch(r"[1-9]\d{10}", s):
        return False
    counts = sorted((s[:10].count(d) for d in set(s[:10])), reverse=True)
    if counts[0] not in (2, 3) or (counts[1:] and counts[1] > 1):
        return False
    return _steuer_check(s[:10]) == int(s[10])


NATIONAL_ID = {
    # country: (id type, validator)
    "NL": ("BSN", is_valid_bsn),
    "DE": ("STEUER_ID", is_valid_steuer_id),
    "FR": ("NIR", is_valid_nir),
    "IE": ("PPSN", is_valid_ppsn),
    "ES": ("DNI", is_valid_dni),
}


def make_national_id(country: str, rng: random.Random, birth_year: int, birth_month: int) -> str:
    return {
        "NL": lambda: make_bsn(rng),
        "DE": lambda: make_steuer_id(rng),
        "FR": lambda: make_nir(rng, birth_year, birth_month),
        "IE": lambda: make_ppsn(rng),
        "ES": lambda: make_dni(rng),
    }[country]()


def luhn_ok(candidate: str) -> bool:
    digits = [int(c) for c in re.sub(r"[\s-]", "", candidate)]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0
