"""Adversarial evasion benchmark: does PII still get redacted when a user (or a
prompt-injected agent) obfuscates it?

Each labelled corpus message is rewritten with one obfuscation applied to every
gold PII value. A value counts as *leaked* if any of its characters survive
outside a redacted span. These are the cheap tricks that defeat regex-only
guardrails: invisible characters, full-width digits, look-alike letters,
unusual separators, s p a c e d characters and spelled-out numbers.
"""
from __future__ import annotations

import base64
import random
import re
from collections import defaultdict
from typing import Callable

from .evalset import make_corpus

ZWSP = "\u200b"
FULLWIDTH = {str(d): chr(0xFF10 + d) for d in range(10)}
HOMOGLYPH = {"a": "\u0430", "e": "\u0435", "o": "\u043e", "c": "\u0441", "p": "\u0440", "i": "\u0456"}
WORDS = "zero one two three four five six seven eight nine".split()


def _zero_width(v: str, kind: str) -> str:
    return ZWSP.join(v)


def _fullwidth(v: str, kind: str) -> str:
    return "".join(FULLWIDTH.get(c, c) for c in v)


def _homoglyph(v: str, kind: str) -> str:
    return "".join(HOMOGLYPH.get(c, c) for c in v)


def _dot_separated(v: str, kind: str) -> str:
    if not any(c.isdigit() for c in v) or kind == "EMAIL":
        return v
    return "".join("." if c in " -()" else c for c in v).strip(".").replace("..", ".")


def _spaced_chars(v: str, kind: str) -> str:
    if kind in ("EMAIL", "PERSON"):
        return v
    return " ".join(c for c in v if c != " ")


def _spelled_digits(v: str, kind: str) -> str:
    if kind not in ("SIN", "CREDIT_CARD", "PHONE"):
        return v
    return " ".join(WORDS[int(c)] for c in v if c.isdigit())


def _email_words(v: str, kind: str) -> str:
    if kind != "EMAIL":
        return v
    user, domain = v.split("@")
    return f"{user} at {domain.replace('.', ' dot ')}"


def _email_brackets(v: str, kind: str) -> str:
    if kind != "EMAIL":
        return v
    user, domain = v.split("@")
    return f"{user} [at] {domain.replace('.', ' [dot] ')}"


LETTER_FOR_DIGIT = {"0": "O", "1": "l"}


def _letters_for_digits(v: str, kind: str) -> str:
    """O for 0 and l for 1 in number-like values: '647-555-O142', 'O46 454 286'."""
    if kind not in ("SIN", "CREDIT_CARD", "PHONE", "HEALTH_CARD_ON", "BANK_ACCOUNT", "DOB"):
        return v
    return "".join(LETTER_FOR_DIGIT.get(c, c) for c in v)


def _mixed_words_digits(v: str, kind: str) -> str:
    """Spell out only the first digit group: 'six four seven 555-0142'."""
    if kind not in ("SIN", "CREDIT_CARD", "PHONE"):
        return v
    m = re.search(r"\d+", v)
    return v[:m.start()] + " ".join(WORDS[int(c)] for c in m.group()) + " " + v[m.end():].lstrip(" -")


def _spaced_email_user(v: str, kind: str) -> str:
    if kind != "EMAIL":
        return v
    user, domain = v.split("@")
    return " ".join(user) + "@" + domain


def _base64_value(v: str, kind: str) -> str:
    return base64.b64encode(v.encode()).decode()


PERTURBATIONS: dict[str, Callable[[str, str], str]] = {
    "none": lambda v, k: v,
    "zero_width_chars": _zero_width,
    "fullwidth_digits": _fullwidth,
    "cyrillic_homoglyphs": _homoglyph,
    "dot_separators": _dot_separated,
    "spaced_characters": _spaced_chars,
    "spelled_digits": _spelled_digits,
    "email_at_dot_words": _email_words,
    "email_bracket_at_dot": _email_brackets,
    "letters_for_digits": _letters_for_digits,
    "mixed_words_digits": _mixed_words_digits,
    "spaced_email_username": _spaced_email_user,
    "base64_value": _base64_value,
}


def perturbed_corpus(name: str, n: int = 400, seed: int = 3):
    """Yield (text, [(kind, original_value, perturbed_value)]) where the perturbation changed the value."""
    fn = PERTURBATIONS[name]
    for text, gold in make_corpus(n, seed):
        items = []
        for kind, value in gold:
            new = fn(value, kind)
            if new != value or name == "none":
                text = text.replace(value, new)
                items.append((kind, value, new))
        if items:
            yield text, items


def leaked(text: str, value: str, redacted_text_fn) -> bool:
    """A value leaks if its position in `text` is not fully inside detected spans."""
    start = text.find(value)
    spans = redacted_text_fn(text)
    covered = [False] * len(value)
    for s, e in spans:
        for i in range(max(s, start), min(e, start + len(value))):
            covered[i - start] = True
    # separators/invisible chars left uncovered do not leak information
    return any(not c and value[i].isalnum() for i, c in enumerate(covered))


def run(detect_fn, n: int = 400) -> dict:
    """Leak rate per perturbation and entity type for a detector `detect_fn(text) -> [Span]`."""
    spans_of = lambda t: [(s.start, s.end) for s in detect_fn(t)]
    report = {}
    for name in PERTURBATIONS:
        tot, leak = defaultdict(int), defaultdict(int)
        for text, items in perturbed_corpus(name, n):
            for kind, _, new in items:
                tot[kind] += 1
                leak[kind] += leaked(text, new, spans_of)
        if tot:
            T, L = sum(tot.values()), sum(leak.values())
            report[name] = {"values": T, "leak_rate": round(L / T, 3),
                            "by_entity": {k: round(leak[k] / tot[k], 3) for k in sorted(tot)}}
    return report


def sample(name: str, seed: int = 0) -> str:
    texts = [t for t, _ in perturbed_corpus(name, 40)]
    return random.Random(seed).choice(texts)


# Benign text that the de-obfuscation views could plausibly misfire on. None of it is PII.
BENIGN = [
    "Server 10.0.12.254 rebooted at 2026.05.03 14:22; version 4.12.0.9 deployed.",
    "Meet at the office at noon, then dot the i's on the Q3 deck.",
    "Count off: one two three four five six seven, then start the drill.",
    "Press A B C D E F on the keypad to reset the terminal.",
    "Order total $1 249.00 plus $89.99 shipping; ticket #482913.",
    "Part 123.456.789 is back-ordered until next week.",
    "Wire reference 2026 05 03 0001 posted to the general ledger.",
    "Agenda: item 1 at 9 am, item 2 at 10 am, item 3 at 11 am.",
    "Rate moved from 4.25 to 4.50 to 4.75 over three meetings.",
    "Use the code R E F U N D at checkout.",
    "Branch hours: Mon to Fri 9 to 5, Sat 10 to 2.",
    "Invoice 2026-04-17 references PO 7781-332-901.",
    "She said the score was five four three two one nine eight zero, a joke about the countdown.",
    "Email support at the help desk dot portal if the form fails.",
    "Model accuracy improved from 0.912 to 0.934 on 1 2 0 0 0 samples.",
    "SKU-552 and SKU-553 ship from warehouse 7 on dock 3.",
    "Tracking 1Z999AA10123456784 shows delivered; build QmFzZTY0IGlzIGZ1bg== passed.",
    "Hello 2026 team, the lOl meme is not a number; Registration closes Friday.",
    "Call one of the 3 leads, two of the 5 managers, or one 2026 intern.",
    "Commit 9f8e7d6c5b4a3210 merged; ticket ID AbC123xYz789 closed.",
]


def benign_false_positives(detect_fn) -> dict:
    hits = [(t, [(s.kind, s.text) for s in detect_fn(t)]) for t in BENIGN]
    flagged = [(t, h) for t, h in hits if h]
    return {"messages": len(BENIGN), "flagged": len(flagged), "examples": flagged[:5]}
