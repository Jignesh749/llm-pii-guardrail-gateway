# LLM PII Guardrail Gateway

A drop-in API gateway that lets employees use ChatGPT-style models on real customer work **without sending Canadian personal information to the model provider**. It detects PII, replaces it with placeholders, calls the LLM, puts the real values back into the answer, and keeps an audit trail that contains no PII itself.

## The problem

Banks, insurers, hospitals and the public sector want the productivity of LLMs, but PIPEDA, PHIPA (Ontario health data) and internal policy forbid sending customer data to third parties. Banning the tools pushes staff to "shadow AI". A gateway in the middle is the pattern most enterprises adopt.

```
Agent / internal app ──► /chat ──► detect PII ──► policy ──► LLM sees only placeholders
                                       │                     │
                          audit log (hashes only)   answer ◄─┘ re-identified for the user
```

## What it does

- **Canadian-aware detectors**: SIN (Luhn checksum), Ontario health card numbers, credit cards (Luhn + length), postal codes (valid first letters), phone, email, date of birth, bank transit/account, person names.
- **Validators reduce false alarms**: a 9-digit order number is not a SIN unless it passes Luhn or is labelled "SIN". When something is labelled as a SIN, it is redacted even if the number looks invalid. Leaking data is worse than redacting a bit too much.
- **Per-entity policy**: `tokenize` (reversible, so the answer can say "Dear Daniel"), `mask` (irreversible, for SIN/card/bank numbers), or `block` (health card numbers stop the request with HTTP 422).
- **Consistent tokens**: the same email appearing twice becomes `<EMAIL_1>` both times, so the model can still reason about the text.
- **Audit log**: who sent what *kind* of data, with a truncated SHA-256 of each value. That's enough for an investigation without creating a new PII store.
- Runs offline with an echo model; set `OPENAI_API_KEY` to call a real model.

## Example

Request to `/chat`:
```
Draft a reply to Customer Daniel Tremblay (daniel.12@example.ca, 647-555-0142). His SIN 046 454 286 was entered wrong on the T4.
```
What the LLM provider actually receives:
```
Draft a reply to Customer <PERSON_1> (<EMAIL_1>, <PHONE_1>). His SIN [SIN REDACTED] was entered wrong on the T4.
```
A prompt containing an Ontario health card number is rejected:
```
422 {"detail": "Prompt contains data that may not leave the organisation: ['HEALTH_CARD_ON']"}
```

## Evaluation

`python -m piiguard.cli eval` scores the detectors on a labelled corpus of 400 synthetic service-desk, payroll, dispute and patient-intake messages, including **hard negatives** (order numbers, part numbers, ticket IDs, prices, shipment dates).

| Entity | Precision | Recall |
|---|---|---|
| SIN, credit card, health card, phone, email, postal code, DOB, person | 1.00 | 1.00 |

The corpus is template-based, so treat these numbers as a regression test, not a benchmark. Building it surfaced two real bugs, both now covered by tests: a regex that pulled a trailing space into card numbers, and labelled SINs starting with 0 being skipped. In production, free-text **names** are the weak spot. The detector list is designed so a spaCy or Microsoft Presidio NER model can be added as one more entry.

## Run it

```bash
pip install -e ".[dev]"
uvicorn piiguard.app:app --reload          # POST /chat, POST /redact, GET /health
echo "SIN: 046 454 286" | python -m piiguard.cli redact
python -m piiguard.cli eval
pytest -q
```

## Tech

Python · FastAPI · Pydantic · regex + checksum validators · httpx · pytest · GitHub Actions
