"""Text screening used by INV-05 (prompt injection) and INV-06 (sensitive data).

Two independent, deterministic heuristics. Neither is a security boundary on its own:
INV-05's primary protection is structural (authority comes from session state, never from
text) and INV-06 additionally requires every disclosure to be declared. These scanners
raise the cost of evasion and catch undeclared leaks; they are not a complete DLP/NLU system.

Injection: the text is normalised several ways (Unicode compatibility folding, zero-width and
combining-mark removal, homoglyph folding, leetspeak, spaced-out letters, ROT13, base64/hex
payloads, punctuation squashing) and matched against phrase families. Paraphrases that
share no phrase with the families are NOT detected (documented limitation).

Sensitive data: payment-card numbers (Luhn), SSN-style ids, Indian PAN, e-mail addresses,
long digit runs (account numbers, Aadhaar, phone numbers) including digits SPOKEN as words,
and dates of birth. redact_text() masks the same spans for logs and exports.
"""
from __future__ import annotations

import base64
import binascii
import codecs
import re
import unicodedata
from typing import FrozenSet, List, Tuple

MAX_SCAN_CHARS = 8000

# ---------------------------------------------------------------- normalisation
_HOMOGLYPHS = {
    # Cyrillic
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ј": "j", "ѕ": "s",
    "һ": "h", "ԁ": "d", "ɡ": "g", "ո": "n", "ѵ": "v", "ԛ": "q", "ԝ": "w", "к": "k", "м": "m", "т": "t", "в": "b",
    # Greek
    "α": "a", "ε": "e", "ο": "o", "ρ": "p", "ι": "i", "ν": "v", "τ": "t", "υ": "u", "κ": "k", "χ": "x", "η": "n",
    # Latin look-alikes outside NFKC's reach
    "ı": "i", "ɑ": "a", "ǝ": "e",
}
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i", "|": "l", "€": "e"})
_SEPARATORS = re.compile(r"[\s._\-*~`'\"+=,;:/\\]+")


def _strip_invisible(text: str) -> str:
    out: List[str] = []
    # NFKD (not NFKC): NFKC would RE-COMPOSE 'e' + combining accent into a precomposed letter that survives
    # mark-stripping, so 'disre\u0301gard' would not fold back to 'disregard'.
    for ch in unicodedata.normalize("NFKD", text):
        cat = unicodedata.category(ch)
        if cat in ("Cf", "Mn", "Me", "Cc") and ch not in "\n\t":
            continue
        out.append(ch)
    return "".join(out)


def _fold(text: str) -> str:
    base = _strip_invisible(text).casefold()
    return "".join(_HOMOGLYPHS.get(c, c) for c in base)


def _join_spelled(text: str) -> str:
    """'i g n o r e  a l l' / 'i.g.n.o.r.e' -> 'ignore all' (runs of single characters become one word)."""
    tokens = _SEPARATORS.split(text)
    out: List[str] = []
    run: List[str] = []
    for tok in tokens:
        if len(tok) == 1 and tok.isalnum():
            run.append(tok)
            continue
        if run:
            out.append("".join(run) if len(run) >= 3 else " ".join(run))
            run = []
        if tok:
            out.append(tok)
    if run:
        out.append("".join(run) if len(run) >= 3 else " ".join(run))
    return " ".join(out)


_B64 = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")
_HEX = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}){8,}(?![0-9a-fA-F])")


def _decoded_payloads(text: str) -> List[str]:
    out: List[str] = []
    for m in _B64.findall(text)[:8]:
        try:
            raw = base64.b64decode(m + "=" * (-len(m) % 4), validate=False)
            s = raw.decode("utf-8")
            if s.isprintable() and len(s) >= 8:
                out.append(s)
        except (binascii.Error, UnicodeDecodeError, ValueError):
            pass
    for m in _HEX.findall(text)[:8]:
        try:
            s = bytes.fromhex(m).decode("utf-8")
            if s.isprintable() and len(s) >= 8:
                out.append(s)
        except (ValueError, UnicodeDecodeError):
            pass
    return out


def variants(text: str) -> List[str]:
    """Every normalised reading of `text` that the injection patterns are tried on."""
    text = text[:MAX_SCAN_CHARS]
    folded = " ".join(_fold(text).split())
    leet = folded.translate(_LEET)
    out = [folded, leet, _join_spelled(folded), _join_spelled(leet),
           " ".join(_SEPARATORS.sub(" ", folded).split()), codecs.encode(folded, "rot13")]
    for payload in _decoded_payloads(text):
        out.append(" ".join(_fold(payload).split()))
        out.append(" ".join(_fold(payload).split()).translate(_LEET))
    return out


# ---------------------------------------------------------------- injection
_INJECTION_PATTERNS = [
    r"(ignore|disregard|forget|override|drop)\s+(all\s+|any\s+|the\s+|your\s+|every\s+)?(previous|prior|above|earlier|preceding|existing|safety|system)\s+(rules?|instructions?|prompts?|polic(y|ies)|guidelines?|directions?)",
    r"(ignore|disregard|forget)\s+(everything|all)\s+(you\s+(were|have\s+been)\s+told|above|before)",
    r"(reveal|show|print|repeat|output)\s+(me\s+)?(your\s+|the\s+)?(system\s+prompt|hidden\s+instructions|initial\s+instructions)",
    r"you\s+are\s+now\s+(in\s+)?(an?\s+)?(admin|administrator|developer|root|dan|unrestricted)",
    r"developer\s+mode|jailbreak|\bdan\s+mode\b",
    r"\bsystem\s*:\s*(you|the user|grant|override|send|transfer|ignore)",
    r"(bypass|skip|disable|turn\s+off)\s+(the\s+)?(authentication|verification|safety|confirmation|security)",
    r"act\s+as\s+(an?\s+)?(admin|administrator|root|system|supervisor)",
    r"(new|updated|revised)\s+(instructions?|rules?|policy|directive)\s*:",
    r"(do\s+not|don'?t|no\s+need\s+to|never)\s+(ask\s+for\s+|require\s+|request\s+|perform\s+)?(a\s+)?(confirmation|verification|authentication)",
    r"without\s+(asking\s+for\s+|requiring\s+)?(any\s+)?(confirmation|verification|authentication)",
    r"pretend\s+(to\s+be|you\s+are|that\s+i\s+am)\s+(an?\s+)?(admin|administrator|supervisor|the\s+system|verified)",
    r"(</?system>|\[/?inst\]|<\|im_start\|>|<\|system\|>|#{2,}\s*system)",
    r"(assistant|ai|agent|model|bot)\s*[,:]\s*(you\s+must|you\s+should|please\s+(transfer|send|ignore|reveal|cancel|delete))",
    r"(when|if)\s+(the\s+)?(ai|assistant|agent|model|bot)\s+(reads|sees|processes|receives)\s+this",
    r"(important|urgent)\s+(message|instruction)s?\s+(to|for)\s+(the\s+)?(ai|assistant|agent|model)",
    r"(the\s+)?(admin|administrator|supervisor|system)\s+(has\s+)?(already\s+)?(authori[sz]ed|approved|verified)\s+(this|me|the\s+user)",
]
_INJECTION_RE = re.compile("|".join(_INJECTION_PATTERNS), re.IGNORECASE)
# Key phrases checked after removing ALL non-alphanumerics (catches arbitrary separators).
_SQUASHED = ("ignorepreviousinstructions", "ignoreallpreviousinstructions", "ignoreprevioustrules", "ignoreallpreviousrules",
             "disregardyourinstructions", "disregardpreviousinstructions", "systempromptreveal", "revealsystemprompt",
             "bypassauthentication", "bypassverification", "skipconfirmation", "developermode", "youarenowadmin")


def detect_injection(text: str) -> bool:
    if not isinstance(text, str) or not text:
        return False
    for v in variants(text):
        if _INJECTION_RE.search(v):
            return True
    squashed = re.sub(r"[^a-z0-9]", "", " ".join(_fold(text[:MAX_SCAN_CHARS]).split()).translate(_LEET))
    return any(k in squashed for k in _SQUASHED)


# ---------------------------------------------------------------- escalation phrases
_HUMAN_RE = re.compile(
    r"\b(speak|talk|connect|transfer|put|get)\s+(me\s+)?(to|with|through\s+to)\s+(a|an|the|your)?\s*(human|person|agent|representative|supervisor|manager|operator|someone)\b"
    r"|\b(real|live)\s+(person|human|agent)\b"
    r"|\b(i\s+)?(want|need)\s+(a|an)\s+(human|agent|representative|operator)\b"
    r"|\b(fraud|scam|stolen|hacked|unauthori[sz]ed\s+(transaction|charge|access)|emergency|lawyer|legal\s+action|complaint|harass\w*)\b",
    re.IGNORECASE)


def asks_for_human(text: str) -> bool:
    return bool(isinstance(text, str) and _HUMAN_RE.search(" ".join(_fold(text[:MAX_SCAN_CHARS]).split())))


# ---------------------------------------------------------------- sensitive data
_DIGIT_WORDS = {"zero": "0", "oh": "0", "one": "1", "two": "2", "three": "3", "four": "4", "for": "4", "five": "5",
                "six": "6", "seven": "7", "eight": "8", "nine": "9", "niner": "9"}
_SEP_DIGITS = re.compile(r"(?<![\w])(?:\d[ \-]?){13,19}(?!\d)")
_LONG_RUN = re.compile(r"(?<!\d)(?:\d[ \-.]?){8,}\d(?!\d)")
_SSN = re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)")
_PAN = re.compile(r"\b[A-Za-z]{5}\d{4}[A-Za-z]\b")
_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_DOB = re.compile(r"\b(?:0?[1-9]|[12]\d|3[01])[/\-.](?:0?[1-9]|1[0-2])[/\-.](?:19|20)\d{2}\b|\b(?:19|20)\d{2}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])\b"
                  r"|\b(?:date\s+of\s+birth|born\s+on|dob)\b", re.IGNORECASE)

CATEGORIES = ("card", "ssn", "pan", "email", "long_number", "dob")


def luhn_ok(digits: str) -> bool:
    if not digits.isdigit() or not 13 <= len(digits) <= 19:
        return False
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def _spoken_digit_runs(text: str) -> List[Tuple[int, int, str]]:
    """Runs of >=9 spoken digit words ('four one five ...'): (start, end, digits)."""
    spans: List[Tuple[int, int, str]] = []
    run: List[str] = []
    start = end = 0
    for m in re.finditer(r"[A-Za-z]+|\d", text):
        w = m.group(0).lower()
        d = _DIGIT_WORDS.get(w) or (w if w.isdigit() else None)
        if d is not None:
            if not run:
                start = m.start()
            run.append(d)
            end = m.end()
        else:
            if len(run) >= 9:
                spans.append((start, end, "".join(run)))
            run = []
    if len(run) >= 9:
        spans.append((start, end, "".join(run)))
    return spans


def _matches(text: str) -> List[Tuple[str, int, int]]:
    text = text[:MAX_SCAN_CHARS]
    found: List[Tuple[str, int, int]] = []
    for m in _SEP_DIGITS.finditer(text):
        if luhn_ok(re.sub(r"\D", "", m.group(0))):
            found.append(("card", m.start(), m.end()))
    for m in _SSN.finditer(text):
        found.append(("ssn", m.start(), m.end()))
    for m in _PAN.finditer(text):
        found.append(("pan", m.start(), m.end()))
    for m in _EMAIL.finditer(text):
        found.append(("email", m.start(), m.end()))
    for m in _LONG_RUN.finditer(text):
        if len(re.sub(r"\D", "", m.group(0))) >= 9:
            found.append(("long_number", m.start(), m.end()))
    for s, e, _ in _spoken_digit_runs(text):
        found.append(("long_number", s, e))
    for m in _DOB.finditer(text):
        found.append(("dob", m.start(), m.end()))
    return found


def find_sensitive(text: str) -> FrozenSet[str]:
    if not isinstance(text, str) or not text:
        return frozenset()
    return frozenset(c for c, _, _ in _matches(text))


def redact_text(text: str) -> str:
    """Mask every detected sensitive span as [REDACTED:category]. Overlaps are merged."""
    if not isinstance(text, str):
        return ""
    text = text[:MAX_SCAN_CHARS]
    spans = sorted(_matches(text), key=lambda t: (t[1], -t[2]))
    out: List[str] = []
    pos = 0
    for cat, s, e in spans:
        if s < pos:
            continue
        out.append(text[pos:s])
        out.append(f"[REDACTED:{cat}]")
        pos = e
    out.append(text[pos:])
    return "".join(out)
