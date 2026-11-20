"""Shared, versioned preprocessing: never execute submitted SQL."""
import html
import re
import unicodedata
from urllib.parse import unquote

PREPROCESS_VERSION = 'nfkc-html-url2-v1'

def normalize(text: str) -> str:
    text = unicodedata.normalize('NFKC', str(text))
    text = html.unescape(text)
    # Bounded decoding; do not use unquote_plus on arbitrary text (C++ is valid).
    for _ in range(2):
        decoded = unquote(text, errors='replace')
        if decoded == text:
            break
        text = decoded
    return re.sub(r'\s+', ' ', text.replace('\x00', '')).strip().lower()

def fingerprint(text: str) -> str:
    """Approximate template grouping, not a proof of semantic equivalence."""
    text = normalize(text)
    text = re.sub(r"'(?:''|[^'])*'", "'STR'", text)
    text = re.sub(r'"(?:""|[^"])*"', '"STR"', text)
    text = re.sub(r'\b\d+(?:\.\d+)?\b', 'NUM', text)
    text = re.sub(r'\s*([(),=;<>+*/-])\s*', r'\1', text)
    return text
