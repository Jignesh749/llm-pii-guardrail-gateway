"""Labelled synthetic corpus of customer-service / back-office messages, including
hard negatives that look like PII but are not (order numbers, SKUs, amounts)."""
from __future__ import annotations

import random

FIRST = ["Priya", "Daniel", "Mei", "Omar", "Sophie", "Arjun", "Chloe", "Marcus", "Fatima", "Liam"]
LAST = ["Sharma", "Tremblay", "Chen", "Haddad", "Gagnon", "Patel", "Roy", "Okafor", "Nguyen", "Wilson"]


def _luhn_complete(prefix: str, length: int, rnd: random.Random) -> str:
    body = prefix + "".join(str(rnd.randint(0, 9)) for _ in range(length - len(prefix) - 1))
    for check in range(10):
        cand = body + str(check)
        d = [int(c) for c in cand]
        if sum(n if i % 2 == 0 else (n * 2 - 9 if n * 2 > 9 else n * 2) for i, n in enumerate(reversed(d))) % 10 == 0:
            return cand
    raise RuntimeError


def _bad_luhn_9(rnd):
    while True:
        s = "".join(str(rnd.randint(0, 9)) for _ in range(9))
        d = [int(c) for c in s]
        if sum(n if i % 2 == 0 else (n * 2 - 9 if n * 2 > 9 else n * 2) for i, n in enumerate(reversed(d))) % 10:
            return s


def make_corpus(n: int = 400, seed: int = 3) -> list[tuple[str, list[tuple[str, str]]]]:
    rnd = random.Random(seed)
    out = []
    for _ in range(n):
        name = f"{rnd.choice(FIRST)} {rnd.choice(LAST)}"
        sin = _luhn_complete(rnd.choice("1234567"), 9, rnd)  # 0 and 8 are not issued to individuals
        sin_fmt = f"{sin[:3]} {sin[3:6]} {sin[6:]}"
        card = _luhn_complete(rnd.choice(["4", "51", "37"]), 16, rnd)
        card_fmt = " ".join(card[i:i + 4] for i in range(0, 16, 4))
        phone = f"({rnd.choice(['416','647','905','613','604'])}) {rnd.randint(200,999)}-{rnd.randint(1000,9999)}"
        email = f"{name.split()[0].lower()}.{rnd.randint(1,99)}@example.ca"
        postal = f"{rnd.choice('MKLNP')}{rnd.randint(1,9)}{rnd.choice('ABCEGHJ')} {rnd.randint(1,9)}{rnd.choice('KLMNPRT')}{rnd.randint(1,9)}"
        dob = f"19{rnd.randint(50,99)}-{rnd.randint(1,12):02d}-{rnd.randint(1,28):02d}"
        hcn = f"{rnd.randint(1000,9999)}-{rnd.randint(100,999)}-{rnd.randint(100,999)}-{rnd.choice(['AB','XK','QT'])}"
        order = _bad_luhn_9(rnd)
        templates = [
            (f"Customer {name} called about order {order}. Callback at {phone} or {email}.",
             [("PERSON", name), ("PHONE", phone), ("EMAIL", email)]),
            (f"Please update payroll: Name: {name}, SIN {sin_fmt}, mailing code {postal}.",
             [("PERSON", name), ("SIN", sin_fmt), ("POSTAL_CODE", postal)]),
            (f"Dispute on card {card_fmt} for $1,249.00 (invoice 2026-04-17). Contact {email}.",
             [("CREDIT_CARD", card_fmt), ("EMAIL", email)]),
            (f"Ms. {name.split()[1]} was born {dob}; shipment SKU-{rnd.randint(100,999)} left the warehouse on 2026-05-0{rnd.randint(1,9)}.",
             [("PERSON", f"Ms. {name.split()[1]}"), ("DOB", dob)]),
            (f"Patient intake: health card {hcn}, phone {phone}.",
             [("HEALTH_CARD_ON", hcn), ("PHONE", phone)]),
            (f"Ticket #{rnd.randint(100000,999999)}: printer on floor 3 jams; part number {order}, cost $89.99.",
             []),
        ]
        out.append(rnd.choice(templates))
    return out
