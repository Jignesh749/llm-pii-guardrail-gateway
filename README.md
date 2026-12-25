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
- **Obfuscation-resistant**: detectors also run on de-obfuscated views of the prompt (invisible characters stripped, full-width digits and Cyrillic/Greek look-alikes normalized, spelled-out and mixed word/digit numbers converted, `O`/`l` standing in for `0`/`1` inside numbers mapped back, base64 tokens decoded, "name at domain dot ca" emails rebuilt, odd separators collapsed). Spans are mapped back to the exact original characters, so redaction and re-identification still work on what the user typed.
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

## Adversarial evasion benchmark

A 1.00 on clean text says little about a guardrail: independent comparisons of commercial LLM guardrails keep finding that simple rewording or encoding slips past filters. `python -m piiguard.cli adversarial` rewrites every PII value in the labelled corpus with one obfuscation and counts a value as **leaked** if any of its letters or digits reach the LLM unredacted.

| Obfuscation (applied to every PII value) | Values | Leak rate, v0.1 regex detectors | Leak rate, with normalized views |
|---|---|---|---|
| none (clean corpus) | 797 | 0.0% | 0.0% |
| zero-width characters between every character | 797 | **100.0%** | 0.0% |
| full-width digits (`６４７`) | 607 | 33.9% | 0.0% |
| Cyrillic look-alike letters in names and emails | 336 | 56.5% | 0.0% |
| dot separators (`046.454.286`) | 461 | 69.0% | 0.0% |
| s p a c e d - o u t characters | 461 | 83.9% | 0.0% |
| spelled-out digits (`four one six ...`) | 272 | **100.0%** | 0.0% |
| `name at example dot ca` | 146 | **100.0%** | 0.0% |
| `name [at] example [dot] ca` | 146 | **100.0%** | 0.0% |
| letters for digits (`O46 454 286`, `647-555-Ol42`) | 375 | 100.0% | **2.4%** |
| mixed words and digits (`six four seven 555-0142`) | 272 | 100.0% | 0.0% |
| spaced-out email username (`d a n i e l . 1 2@example.ca`) | 146 | 100.0% | 0.0% |
| base64-encoded value (`MDQ2IDQ1NCAyODY=`) | 797 | 100.0% | 0.0% |

A single zero-width space between characters defeated every detector in v0.1. Clean-corpus precision and recall stay at 1.00, and a stress set of 16 benign look-alikes (IP addresses, version strings, dotted timestamps, spaced-out promo codes, counted-out numbers) produces no false positives. Building that set caught one regression, a dotted timestamp `2026.05.03 14:22` glued into a 10-digit "phone number", which is now prevented by requiring numbers found only after separator-collapsing to have their type's real digit grouping (3-3-4 for phones, 3-3-3 for SINs, 4-4-4-4 for cards) or be fully spaced out.

(The CLI's "raw" column shows the current regexes with normalization switched off; dot separators read 28% there because three patterns now also accept dots.)

The last four rows were the known gaps listed in the first version of this README. Before the fix, each one leaked every value (2026-12-25).

- **Letters for digits.** A run made only of digits, `O/o/I/l/|` and separators is rewritten when it has at least 4 real digits and no more than 2 substituted letters per digit. Checksums and context words then decide as before. The 2.4% residual is 9 dates of birth with fewer than 4 real digits left (`l95O-O4-lO`). Lowering the bar would start turning words made only of those letters into numbers, so this case is accepted.
- **Base64.** A token of 12 or more characters that decodes to printable ASCII is replaced inline by its decoded text. Context words such as `Customer …` and `SIN …` therefore still apply. A hit redacts the whole token, and re-identification restores it exactly.
- **Mixed words and digits.** Runs with at least two digit words and one digit group, totalling 7 or more digits, are joined into digit groups.
- **Spaced-out email usernames.** The spaced-run joiner now also stops at `@`.
- The benign stress set grew to 20 messages. The new ones are a UPS tracking number, a base64 build tag that decodes to harmless text, hex commit ids, `lOl` and digit words used as ordinary words. None is flagged, and clean-corpus precision and recall stay at 1.00.

**Still not handled:** hex, URL or other encodings, and PII split across several messages or across a tool call and a prompt. The obfuscations and the fixes were written together, so treat the zeros above as a regression bar. A red-team set written by someone else is the real test.

## Run it

```bash
pip install -e ".[dev]"
uvicorn piiguard.app:app --reload          # POST /chat, POST /redact, GET /health
echo "SIN: 046 454 286" | python -m piiguard.cli redact
python -m piiguard.cli eval
python -m piiguard.cli adversarial         # leak rate per obfuscation, raw vs normalized
pytest -q
```

## Tech

Python · FastAPI · Pydantic · regex + checksum validators · Unicode NFKC normalization · httpx · pytest · GitHub Actions
