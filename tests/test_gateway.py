import pytest
from fastapi.testclient import TestClient

from piiguard.app import create_app
from piiguard.cli import evaluate
from piiguard.detectors import detect, luhn_ok
from piiguard.vault import BlockedError, redact, reidentify


def test_luhn():
    assert luhn_ok("046 454 286")       # canonical valid SIN example
    assert not luhn_ok("123 456 789")


def test_order_number_is_not_a_sin():
    assert not [s for s in detect("order 123456789 shipped") if s.kind == "SIN"]


def test_labelled_sin_is_redacted_even_if_unusual():
    # 046 454 286 starts with 0 and a mistyped SIN fails Luhn; context still wins (fail safe)
    for txt in ("His SIN 046 454 286 is wrong", "SIN: 123 456 789"):
        assert [s for s in detect(txt) if s.kind == "SIN"], txt


def test_tokenize_and_reidentify_roundtrip():
    text = "Customer Priya Sharma (priya.4@example.ca) asked; email priya.4@example.ca again."
    r = redact(text)
    assert "Priya Sharma" not in r.text and "@" not in r.text
    assert r.text.count("<EMAIL_1>") == 2          # same value -> same token
    assert reidentify(r.text, r.vault) == text


def test_card_is_masked_irreversibly():
    r = redact("Card 4111 1111 1111 1111 declined")
    assert "[CREDIT_CARD REDACTED]" in r.text and not r.vault


def test_health_card_blocks_prompt():
    with pytest.raises(BlockedError):
        redact("health card 1234-567-890-AB")


def test_api_never_sends_pii_to_llm(tmp_path, monkeypatch):
    monkeypatch.setattr("piiguard.app.AUDIT_LOG", tmp_path / "audit.jsonl")
    seen = []
    client = TestClient(create_app(llm=lambda p: seen.append(p) or "Reply to <PERSON_1> at <PHONE_1>."))
    r = client.post("/chat", json={"user": "agent7", "prompt": "Customer Omar Haddad called from (416) 555-0199."})
    assert r.status_code == 200
    assert "Omar" not in seen[0] and "555" not in seen[0]
    assert r.json()["answer"] == "Reply to Omar Haddad at (416) 555-0199."
    assert "Omar" not in (tmp_path / "audit.jsonl").read_text()


def test_corpus_quality_bar():
    rep = evaluate(300)
    assert rep["overall"]["precision"] >= 0.95 and rep["overall"]["recall"] >= 0.95
