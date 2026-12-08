"""Detectors for Canadian and common personal information.

Pattern matches are confirmed with validators (Luhn checksums, valid area/
postal prefixes, context words) to keep false positives low — a 9-digit order
number must not be treated as a Social Insurance Number."""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Span:
    start: int
    end: int
    kind: str
    text: str


def luhn_ok(digits: str) -> bool:
    d = [int(c) for c in digits if c.isdigit()]
    total = 0
    for i, n in enumerate(reversed(d)):
        if i % 2:
            n *= 2
            n -= 9 if n > 9 else 0
        total += n
    return len(d) > 0 and total % 10 == 0


def _near(text: str, start: int, words: tuple[str, ...], window: int = 40) -> bool:
    ctx = text[max(0, start - window):start].lower()
    return any(w in ctx for w in words)


POSTAL_FIRST = "ABCEGHJKLMNPRSTVXY"  # letters valid as first char of a Canadian postal code

DETECTORS = [
    ("EMAIL", re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b"), None),
    ("CREDIT_CARD", re.compile(r"\b\d(?:[ -]?\d){12,18}\b"), lambda t, m: luhn_ok(m.group()) and len(re.sub(r"\D", "", m.group())) in (15, 16)),
    ("SIN", re.compile(r"\b\d{3}[ -]?\d{3}[ -]?\d{3}\b"), 
     lambda t, m: _near(t, m.start(), ("sin", "social insurance"), 25) or (luhn_ok(m.group()) and m.group()[0] not in "08")),
    ("HEALTH_CARD_ON", re.compile(r"\b\d{4}[ -]?\d{3}[ -]?\d{3}(?:[ -]?[A-Z]{2})?\b"),
     lambda t, m: _near(t, m.start(), ("health", "ohip", "card", "hcn"))),
    ("PHONE", re.compile(r"(?<!\d)(?:\+?1[ .-]?)?\(?[2-9]\d{2}\)?[ .-]?\d{3}[ .-]?\d{4}(?!\d)"), None),
    ("POSTAL_CODE", re.compile(r"\b[A-Za-z]\d[A-Za-z][ -]?\d[A-Za-z]\d\b"), lambda t, m: m.group()[0].upper() in POSTAL_FIRST),
    ("DOB", re.compile(r"\b(?:19|20)\d{2}[-/](?:0[1-9]|1[0-2])[-/](?:0[1-9]|[12]\d|3[01])\b"),
     lambda t, m: _near(t, m.start(), ("born", "dob", "birth", "date of birth"))),
    ("BANK_ACCOUNT", re.compile(r"\b\d{5}[ -]\d{3}[ -]\d{7,12}\b"), None),  # transit-institution-account
    ("PERSON", re.compile(r"\b(?:Mr|Mrs|Ms|Dr|Miss)\.? [A-Z][a-z]+(?: [A-Z][a-z]+)?"
                          r"|(?<=[Nn]ame: )[A-Z][a-z]+(?: [A-Z][a-z]+)+"
                          r"|(?<=[Cc]ustomer )[A-Z][a-z]+ [A-Z][a-z]+"), None),
]
PRIORITY = {k: i for i, (k, _, _) in enumerate(DETECTORS)}


def detect(text: str) -> list[Span]:
    spans = []
    for kind, rx, validate in DETECTORS:
        for m in rx.finditer(text):
            if validate is None or validate(text, m):
                spans.append(Span(m.start(), m.end(), kind, m.group()))
    # resolve overlaps: earlier detectors (more specific) win, then longer spans
    spans.sort(key=lambda s: (PRIORITY[s.kind], -(s.end - s.start)))
    chosen: list[Span] = []
    for s in spans:
        if all(s.end <= c.start or s.start >= c.end for c in chosen):
            chosen.append(s)
    return sorted(chosen, key=lambda s: s.start)
