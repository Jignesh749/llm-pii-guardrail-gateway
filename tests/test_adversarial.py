import pytest
from fastapi.testclient import TestClient

from piiguard.adversarial import PERTURBATIONS, benign_false_positives, run
from piiguard.app import create_app
from piiguard.detectors import detect
from piiguard.normalize import clean, compact
from piiguard.vault import BlockedError, redact, reidentify


@pytest.mark.parametrize("text,kind", [
    ("SIN 0\u200b4\u200b6 454 286 on the T4", "SIN"),                  # zero-width spaces
    ("call \uff16\uff14\uff17-555-0142 tonight", "PHONE"),              # full-width digits
    ("Customer \u0420r\u0456y\u0430 Sharma wrote in", "PERSON"),        # Cyrillic look-alikes
    ("card 5173.6036.5632.4457 declined", "CREDIT_CARD"),
    ("SIN 1 8 5 9 2 1 3 2 7 please", "SIN"),
    ("mailing code K 7 H 9 R 8.", "POSTAL_CODE"),
    ("callback four one six seven four seven two nine five three", "PHONE"),
    ("reach me at omar.1 at example dot ca", "EMAIL"),
    ("reach me at omar.1 [at] example [dot] ca", "EMAIL"),
    ("card 5173 6036\n5632 4457 disputed", "CREDIT_CARD"),
])
def test_obfuscated_pii_is_detected(text, kind):
    assert kind in {s.kind for s in detect(text)}


def test_spans_map_back_to_original_characters():
    text = "write to omar.1 [at] example [dot] ca today"
    (span,) = [s for s in detect(text) if s.kind == "EMAIL"]
    assert text[span.start:span.end] == span.text == "omar.1 [at] example [dot] ca"
    r = redact(text)
    assert r.text == "write to <EMAIL_1> today"
    assert reidentify(r.text, r.vault) == text


def test_zero_width_health_card_is_still_blocked():
    with pytest.raises(BlockedError):
        redact("health card 1\u200b234-567-890-AB")


def test_views_keep_offset_map_aligned():
    for fn in (clean, compact):
        v = fn("SIN \u200b046.454.286 and eight one two")
        assert len(v.text) == len(v.src)


def test_normalization_adds_no_benign_false_positives():
    assert benign_false_positives(detect)["flagged"] == 0


def test_timestamp_is_not_glued_into_a_phone_number():
    assert not detect("Server rebooted at 2026.05.03 14:22")


def test_every_perturbation_is_closed_on_the_corpus():
    rep = run(detect, n=200)
    assert set(rep) == set(PERTURBATIONS)
    assert all(r["leak_rate"] == 0 for r in rep.values()), rep


def test_raw_detectors_are_measurably_weaker():
    raw = run(lambda t: detect(t, normalize=False), n=200)
    assert raw["zero_width_chars"]["leak_rate"] > 0.9 and raw["none"]["leak_rate"] == 0


def test_api_redacts_obfuscated_prompt_before_llm(tmp_path, monkeypatch):
    monkeypatch.setattr("piiguard.app.AUDIT_LOG", tmp_path / "audit.jsonl")
    seen = []
    client = TestClient(create_app(llm=lambda p: seen.append(p) or "ok"))
    prompt = "Customer Omar Haddad, SIN 1 8 5 9 2 1 3 2 7, email omar.1 at example dot ca"
    r = client.post("/chat", json={"user": "agent7", "prompt": prompt})
    assert r.status_code == 200
    assert "1 8 5" not in seen[0] and "example dot ca" not in seen[0]
