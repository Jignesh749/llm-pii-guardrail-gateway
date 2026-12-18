# Changelog

## 2026-12-18
- Added an adversarial evasion benchmark (`piiguard.adversarial`, `cli adversarial`): 8 obfuscations applied to every labelled PII value, plus a benign look-alike stress set.
- Added `piiguard.normalize`: de-obfuscated detection views (zero-width removal, NFKC, homoglyph mapping, spelled-out digits, spoken emails, separator collapsing) with offset mapping back to the original prompt.
- Leak rate under obfuscation went from 28-100% (zero-width characters: 100%) to 0% on every benchmark perturbation, with clean-corpus precision/recall unchanged at 1.00 and no benign false positives.
- DOB, postal code and Ontario health card patterns now also accept dot separators.

## 2026-12-08
- Initial release: Canadian PII detectors with validators, tokenize/mask/block policy, FastAPI gateway and audit log.
