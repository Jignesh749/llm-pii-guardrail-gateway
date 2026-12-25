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
    ("SIN O46 454 286 on file", "SIN"),                                 # letter O for zero
    ("call 647-555-Ol42 after 5", "PHONE"),                            # O and l for 0 and 1
    ("call six four seven 555-0142 after 5", "PHONE"),                 # words and digits mixed
    ("call (four one six) 264-8897", "PHONE"),
    ("write to d a n i e l . 1 2@example.ca", "EMAIL"),                # spaced-out username
    ("SIN MDQ2IDQ1NCAyODY= from the form", "SIN"),                    # base64 of "046 454 286"
    ("Customer RGFuaWVsIFRyZW1ibGF5 asked for a refund", "PERSON"),    # base64 name keeps its context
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
    # Documented residual: dates of birth with fewer than 4 real digits left
    # ("l95O-O4-lO") are not rewritten, to keep words made of O/l from turning into numbers.
    residual = {"letters_for_digits": 0.05}
    assert all(r["leak_rate"] <= residual.get(k, 0) for k, r in rep.items()), rep
    assert set(rep["letters_for_digits"]["by_entity"]) >= {"SIN", "PHONE", "CREDIT_CARD"}
    assert all(rep["letters_for_digits"]["by_entity"][k] == 0 for k in ("SIN", "PHONE", "CREDIT_CARD"))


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


def test_base64_span_covers_the_whole_token_and_round_trips():
    text = "fwd ZGFuaWVsLjEyQGV4YW1wbGUuY2E= please"
    (span,) = [s for s in detect(text) if s.kind == "EMAIL"]
    assert span.text == "ZGFuaWVsLjEyQGV4YW1wbGUuY2E="
    r = redact(text)
    assert r.text == "fwd <EMAIL_1> please"
    assert reidentify(r.text, r.vault) == text


def test_new_views_leave_ordinary_text_alone():
    for text in ["Hello 2026 team, lOl", "Registration opens 2026-05-01", "one of the 3 leads"]:
        assert clean(text).text == text
