"""De-obfuscation views of a prompt, with an exact map back to original offsets.

Detectors run on the original text *and* on normalized views; every span found
in a view is mapped back to the characters of the original prompt, so redaction
still replaces exactly what the user typed. Normalization can therefore only add
detections, and the existing validators (Luhn, context words) still guard
precision on the aggressive view.

Views:
  clean      NFKC (full-width digits -> ASCII), invisible format characters
             (zero-width space/joiners, soft hyphen, BOM) removed, Cyrillic/Greek
             look-alike letters mapped to Latin, spelled-out digit runs
             ("zero four six ...") and mixed word/digit numbers ("six four seven
             555 0142") converted, letters standing in for digits inside numbers
             ("O46 454 286", "647-555-Ol42") mapped back to digits, base64 tokens
             that decode to printable text replaced by the decoded text, and
             "name at domain dot ca" emails rebuilt.
  compact    clean + s p a c e d - o u t character runs joined and separators
             inside digit runs (". _ / , space newline") collapsed, so "046.454.286",
             "0 4 6 4 5 4 2 8 6" and "M 5 V 2 K 3" read as one value.
"""
from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass

HOMOGLYPHS = str.maketrans({
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0441": "c", "\u0440": "p", "\u0445": "x", "\u0443": "y",
    "\u0456": "i", "\u0458": "j", "\u0455": "s", "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K",
    "\u041c": "M", "\u041d": "H", "\u041e": "O", "\u0420": "P", "\u0421": "C", "\u0422": "T", "\u0425": "X",
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0397": "H", "\u0399": "I", "\u039a": "K", "\u039c": "M",
    "\u039d": "N", "\u039f": "O", "\u03a1": "P", "\u03a4": "T", "\u03a7": "X", "\u03bf": "o",
})
DIGIT_WORDS = {w: str(i) for i, w in enumerate("zero one two three four five six seven eight nine".split())}
DIGIT_WORDS["oh"] = "0"
_WORD_RUN = re.compile(r"\b(?:(?:zero|one|two|three|four|five|six|seven|eight|nine|oh)[\s,-]+){6,}"
                       r"(?:zero|one|two|three|four|five|six|seven|eight|nine|oh)\b", re.I)
_AT = r"\s*(?:\[at\]|\(at\)|\{at\}|\s+at\s+|@)\s*"
_DOT = r"\s*(?:\[dot\]|\(dot\)|\{dot\}|\s+dot\s+|\.)\s*"
_TLD = r"(?:ca|com|org|net|gov|edu|io|co|info|biz|us|uk)"
_SPOKEN_EMAIL = re.compile(rf"\b([\w.+-]+){_AT}([\w-]+(?:{_DOT}[\w-]+)*{_DOT}{_TLD})\b", re.I)
_DIGIT_SEP = re.compile(r"(?<=\d)[ ._/,\n\u00a0]{1,2}(?=\d)")
# "M 5 V 2 K 3", "1 9 7 5 - 0 3 - 1 2": runs of 5+ single characters separated by single spaces
_SPACED_RUN = re.compile(r"(?<![^\s(])(?:[A-Za-z0-9./()+-] ){4,}[A-Za-z0-9./()+-](?=[\s.,;:!?@]|$)")
_DIGIT_WORD = r"(?:zero|one|two|three|four|five|six|seven|eight|nine|oh)"
# "six four seven 555-0142": digit words and digit groups in one run
_MIXED_RUN = re.compile(rf"\b(?:(?:{_DIGIT_WORD}|\d+)[\s,()-]+){{2,}}(?:{_DIGIT_WORD}|\d+)\b", re.I)
# "O46 454 286", "647-555-Ol42": O/o for 0 and l/I/| for 1 inside a number
LETTER_DIGITS = str.maketrans({"O": "0", "o": "0", "l": "1", "I": "1", "|": "1"})
_LETTER_DIGIT_RUN = re.compile(r"(?<![A-Za-z0-9])[0-9OoIl|](?:[ .()/-]{0,2}[0-9OoIl|]){6,}(?![A-Za-z0-9])")
# base64 tokens long enough to hide a phone number, SIN or email
_B64 = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{8,}={0,2}(?![A-Za-z0-9+/=])")


@dataclass
class View:
    """Normalized text plus, for each of its characters, the original [start, end) it came from."""
    text: str
    src: list[tuple[int, int]]

    def to_original(self, start: int, end: int) -> tuple[int, int]:
        return self.src[start][0], self.src[end - 1][1]


def _identity(text: str) -> View:
    return View(text, [(i, i + 1) for i in range(len(text))])


def _map_chars(v: View, fn) -> View:
    out, src = [], []
    for ch, s in zip(v.text, v.src):
        for c in fn(ch):
            out.append(c)
            src.append(s)
    return View("".join(out), src)


def _sub(v: View, rx: re.Pattern, repl) -> View:
    """Regex substitution that keeps the offset map: replacement chars map to the whole matched source range."""
    out, src, last = [], [], 0
    for m in rx.finditer(v.text):
        out.append(v.text[last:m.start()])
        src.extend(v.src[last:m.start()])
        r = repl(m)
        if r is None:  # keep the match unchanged
            out.append(m.group())
            src.extend(v.src[m.start():m.end()])
        elif r:
            span = (v.src[m.start()][0], v.src[m.end() - 1][1])
            out.append(r)
            src.extend([span] * len(r))
        last = m.end()
    out.append(v.text[last:])
    src.extend(v.src[last:])
    return View("".join(out), src)


def _clean_char(ch: str) -> str:
    if unicodedata.category(ch) == "Cf":  # zero-width space/joiners, soft hyphen, BOM, bidi marks
        return ""
    return unicodedata.normalize("NFKC", ch).translate(HOMOGLYPHS)


def _spoken_email(m: re.Match) -> str | None:
    if "@" in m.group() and not re.search(r"\[|\(|\{|\s", m.group()):
        return None  # already a plain email
    user, domain = m.group(1), m.group(2)
    domain = re.sub(_DOT, ".", domain, flags=re.I)
    return f"{user}@{domain}"


def _letter_digits(m: re.Match) -> str | None:
    run = m.group()
    digits = sum(c.isdigit() for c in run)
    letters = sum(c in "OoIl|" for c in run)
    if digits < 4 or not 1 <= letters <= 2 * digits:
        return None
    return run.translate(LETTER_DIGITS)


def _mixed_digits(m: re.Match) -> str | None:
    tokens = re.findall(r"[a-z]+|\d+", m.group(), re.I)
    words = sum(t.isalpha() for t in tokens)
    if words < 2 or words == len(tokens):  # all-word runs are handled by _WORD_RUN
        return None
    groups, cur = [], ""
    for t in tokens:
        if t.isalpha():
            cur += DIGIT_WORDS[t.lower()]
        else:
            if cur:
                groups.append(cur)
                cur = ""
            groups.append(t)
    if cur:
        groups.append(cur)
    if sum(len(g) for g in groups) < 7:
        return None
    return "-".join(groups)


def _base64(m: re.Match) -> str | None:
    tok = m.group()
    if len(tok) % 4 or len(tok) < 12:
        return None
    try:
        dec = base64.b64decode(tok, validate=True).decode("ascii")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    if not dec or not all(32 <= ord(c) < 127 for c in dec):
        return None
    return dec  # inline, so context words ("Customer ...", "SIN ...") still apply


def clean(text: str) -> View:
    v = _map_chars(_identity(text), _clean_char)
    v = _sub(v, _B64, _base64)
    v = _sub(v, _LETTER_DIGIT_RUN, _letter_digits)
    v = _sub(v, _MIXED_RUN, _mixed_digits)
    v = _sub(v, _WORD_RUN, lambda m: "".join(DIGIT_WORDS[w.lower()] for w in re.findall(r"[a-z]+", m.group(), re.I)))
    v = _sub(v, _SPOKEN_EMAIL, _spoken_email)
    return v


def compact(text: str) -> View:
    v = _sub(clean(text), _SPACED_RUN, lambda m: m.group().replace(" ", ""))
    return _sub(v, _DIGIT_SEP, lambda m: "")


def views(text: str) -> list[View]:
    return [_identity(text), clean(text), compact(text)]
