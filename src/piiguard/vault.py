"""Policy-driven redaction with reversible tokenization.

Each entity type gets an action:
  tokenize - replace with a stable placeholder like <PERSON_1>; the original is kept
             in a per-request vault so the LLM's answer can be re-identified for the user
  mask     - irreversible replacement (e.g. card numbers never come back)
  block    - refuse to send the prompt at all
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from .detectors import detect

DEFAULT_POLICY = {
    "PERSON": "tokenize", "EMAIL": "tokenize", "PHONE": "tokenize", "POSTAL_CODE": "tokenize",
    "DOB": "tokenize", "SIN": "mask", "CREDIT_CARD": "mask", "BANK_ACCOUNT": "mask",
    "HEALTH_CARD_ON": "block",
}


class BlockedError(ValueError):
    pass


@dataclass
class Redaction:
    text: str
    vault: dict[str, str] = field(default_factory=dict)
    findings: list[dict] = field(default_factory=list)


def redact(text: str, policy: dict[str, str] | None = None) -> Redaction:
    policy = {**DEFAULT_POLICY, **(policy or {})}
    spans = detect(text)
    blocked = [s.kind for s in spans if policy.get(s.kind) == "block"]
    if blocked:
        raise BlockedError(f"Prompt contains data that may not leave the organisation: {sorted(set(blocked))}")
    vault: dict[str, str] = {}
    reverse: dict[tuple[str, str], str] = {}
    counters: dict[str, int] = {}
    out, last, findings = [], 0, []
    for s in spans:
        action = policy.get(s.kind, "mask")
        out.append(text[last:s.start])
        if action == "tokenize":
            key = (s.kind, s.text.lower())
            if key not in reverse:  # same value -> same token, so the LLM can reason about it
                counters[s.kind] = counters.get(s.kind, 0) + 1
                reverse[key] = f"<{s.kind}_{counters[s.kind]}>"
                vault[reverse[key]] = s.text
            out.append(reverse[key])
        else:
            out.append(f"[{s.kind} REDACTED]")
        last = s.end
        findings.append({"kind": s.kind, "action": action,
                         "sha256": hashlib.sha256(s.text.encode()).hexdigest()[:16]})  # audit without storing PII
    out.append(text[last:])
    return Redaction("".join(out), vault, findings)


def reidentify(text: str, vault: dict[str, str]) -> str:
    for token, original in sorted(vault.items(), key=lambda kv: -len(kv[0])):
        text = text.replace(token, original)
    return text
