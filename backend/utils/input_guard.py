import re

_BLOCKED_WORDS = {
    "fuck", "fucking", "shit", "bitch", "asshole", "bastard",
    "dick", "cunt", "slut", "whore", "motherfucker",
}

_LEET_MAP = str.maketrans({"@": "a", "4": "a", "3": "e", "1": "i", "!": "i", "0": "o", "$": "s", "5": "s"})


def sanitize_project_context(raw: str | None) -> tuple[str | None, str | None]:
    """
    Allows normal text and honest typos.
    Only ignores profanity or pure non-letter noise while keeping the dependency scan running.
    """
    if not raw or not raw.strip():
        return None, None

    text = " ".join(raw.strip().split())[:300]
    normalized = text.lower().translate(_LEET_MAP)
    tokens = re.findall(r"[a-z]+", normalized)

    if any(tok in _BLOCKED_WORDS for tok in tokens):
        return None, "Project context was ignored. Scan completed using your dependency file."

    # Only ignore pure symbol/number noise with fewer than 2 letters
    if len(re.findall(r"[A-Za-z]", text)) < 2:
        return None, "Project context was ignored. Scan completed using your dependency file."

    return text, None