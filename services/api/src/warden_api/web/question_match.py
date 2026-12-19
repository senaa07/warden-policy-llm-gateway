"""Fixed rules: are two questions the same question, reworded? Pure, no model, no I/O.

Used together with the embedding score (a saved answer for a reworded question is served only when
both agree). A wrong match is a wrong answer and a missed match is only a normal run, so every rule is
strict: every word that is not filler must be equal and in the same order, every token with a digit
too, and any symbol other than ordinary punctuation counts as a word (C++ / C#, $500 / 500, < / >).
"""

import re
import unicodedata

_LEAD = re.compile(
    r"^(?:(?:hi|hello|hey|please)\s+)*(?:(?:can|could|would)\s+you\s+(?:please\s+)?"
    r"(?:tell|explain|show|give|describe|list)\b|i\s+(?:want|need)\s+to\s+know\b)",
    re.IGNORECASE,
)
# a word (digits and letters, joined inside by . , : / % -), or any single other character
_TOKEN = re.compile(r"[^\W_]+(?:[.,:/%-][^\W_]+)*%?|\S")
_ORDINARY = frozenset("?.!,;:'\"()-")
_FILLER = frozenset(
    [
        "a",
        "an",
        "the",
        "what",
        "which",
        "is",
        "are",
        "be",
        "do",
        "does",
        "how",
        "i",
        "we",
        "me",
        "our",
        "of",
        "for",
        "in",
        "on",
        "at",
        "about",
        "please",
        "tell",
        "explain",
        "show",
        "give",
        "describe",
        "list",
        "work",
        "works",
        "say",
        "says",
        "there",
        "here",
        "policy",
        "policies",
        "rule",
        "rules",
        "know",
    ]
)
_SYNONYM = {
    "whats": "", "hows": "", "cant": "cannot", "dont": "not", "doesnt": "not", "isnt": "not",
    "arent": "not", "wont": "not", "couldnt": "not", "shouldnt": "not", "mustnt": "not",
}  # fmt: skip
_NO_STEM = frozenset({"news"})


def _stem(w: str) -> str:
    if w in _NO_STEM:
        return w
    if w.endswith("ies") and len(w) > 4:
        return w[:-3] + "y"
    if w.endswith("s") and not w.endswith(("ss", "us", "is", "as")) and len(w) > 3:
        return w[:-1]
    return w


def question_signature(question: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """(tokens with a digit, all other words and symbols), each in order. Equal signatures with
    at least one word mean the same question."""
    t = unicodedata.normalize("NFKC", question).strip()
    t = t.translate({0x2019: "'", 0x2018: "'", 0x201C: '"', 0x201D: '"'})
    stripped = _LEAD.sub("", t, count=1)
    first = stripped is t or stripped == t  # no lead removed: the first word is the sentence start
    t = re.sub(r"'s\b", "", stripped.strip(), flags=re.IGNORECASE).replace("'", "")
    nums: list[str] = []
    words: list[str] = []
    for i, tok in enumerate(_TOKEN.findall(t)):
        if len(tok) == 1 and not tok.isalnum():
            if tok not in _ORDINARY:
                words.append("sym:" + tok)
            continue
        if tok == "A" and not (i == 0 and first):
            words.append("A")  # "plan A" is not the article
            continue
        w = _SYNONYM.get(tok.casefold(), tok.casefold())
        if not w or w in _FILLER:
            continue
        if any(c.isdigit() for c in w):
            nums.append(w)
        else:
            words.append(_stem(w))
    return tuple(nums), tuple(words)


def same_question(a: str, b: str) -> bool:
    sa, sb = question_signature(a), question_signature(b)
    return bool(sa[1]) and sa == sb
