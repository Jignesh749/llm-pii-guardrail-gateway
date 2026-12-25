# Changelog

## 2026-12-25
- Closed the four known gaps from the README: letters for digits, mixed word/digit numbers, spaced-out email usernames and base64-encoded values. Before the fix each leaked 100% of values. After it, leak rates are 2.4%, 0%, 0% and 0%. The residual is 9 dates of birth with fewer than 4 real digits left.
- Added the four obfuscations to the adversarial benchmark and four benign look-alikes to the stress set (20 messages, 0 flagged). Clean-corpus precision and recall are unchanged at 1.00.

## 2026-12-18
- Added an adversarial evasion benchmark (`piiguard.adversarial`, `cli adversarial`): 8 obfuscations applied to every labelled PII value, plus a benign look-alike stress set.
- Added `piiguard.normalize`: de-obfuscated detection views (zero-width removal, NFKC, homoglyph mapping, spelled-out digits, spoken emails, separator collapsing) with offset mapping back to the original prompt.
- Leak rate under obfuscation went from 28-100% (zero-width characters: 100%) to 0% on every benchmark perturbation, with clean-corpus precision/recall unchanged at 1.00 and no benign false positives.
- DOB, postal code and Ontario health card patterns now also accept dot separators.

## 2026-12-08
- Initial release: Canadian PII detectors with validators, tokenize/mask/block policy, FastAPI gateway and audit log.
