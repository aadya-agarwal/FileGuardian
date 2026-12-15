"""
FileGuardian – does a file look encrypted? The trace ransomware cannot avoid.

Encrypted data is indistinguishable from random bytes. Random-looking content alone proves
nothing, though: photos, zip files and videos are just as dense. So a file is only judged by
what its name promises: a .csv must not consist of random bytes, and a .docx or .jpg must
still start like one. Names this module does not know (.gpg, .bin, .zst ...) are never judged,
except when a known one is inside: report.docx.locked is still checked as a Word file.
"""
import math
import os
from collections import Counter
from typing import Optional

BLOCK = 4096
MIN_SIZE = 1024                   # too few bytes cannot be told apart from ordinary ones

_TEXT = {".txt", ".md", ".csv", ".tsv", ".json", ".xml", ".yaml", ".yml", ".ini", ".cfg", ".conf", ".toml", ".env",
         ".html", ".htm", ".css", ".js", ".ts", ".py", ".java", ".c", ".h", ".cpp", ".cs", ".go", ".rs", ".rb", ".php",
         ".sh", ".bat", ".ps1", ".sql", ".tex", ".rtf", ".svg", ".eml", ".ics", ".vcf", ".srt"}
_ZIP, _OLE = b"PK", b"\xd0\xcf\x11\xe0"          # OLE: old Office files, and new ones with a password
_STARTS_WITH = {
    **{ext: (_ZIP, _OLE) for ext in (".docx", ".xlsx", ".pptx", ".docm", ".xlsm")},
    **{ext: (_ZIP,) for ext in (".zip", ".odt", ".ods", ".odp", ".epub", ".jar")},
    **{ext: (_OLE,) for ext in (".doc", ".xls", ".ppt", ".msg")},
    ".pdf": (b"%PDF",), ".png": (b"\x89PNG",), ".jpg": (b"\xff\xd8",), ".jpeg": (b"\xff\xd8",), ".gif": (b"GIF8",),
    ".bmp": (b"BM",), ".gz": (b"\x1f\x8b",), ".7z": (b"7z\xbc\xaf",), ".rar": (b"Rar!",), ".mp3": (b"ID3", b"\xff"),
}


def original_name(path: str) -> str:
    """The name with a known file type in it: report.docx.locked -> report.docx."""
    name = path
    for _ in range(3):
        base, ext = os.path.splitext(name)
        if not ext:
            return path
        if ext.lower() in _TEXT or ext.lower() in _STARTS_WITH:
            return name
        name = base
    return path


def entropy(data: bytes) -> float:
    """Bits of information per byte: English text about 4.5, encrypted data close to 8."""
    total = len(data)
    return -sum(n / total * math.log2(n / total) for n in Counter(data).values()) if total else 0.0


def _random(block: bytes) -> bool:
    # A short random sample cannot reach 8 bits; this is what it reaches on average, less a margin
    return len(block) >= MIN_SIZE and entropy(block) > 8 - 255 / (2 * len(block) * math.log(2)) - 0.15


def looks_encrypted(path: str) -> Optional[str]:
    """Why the file looks encrypted, or None. Reads at most 12 KB."""
    ext = os.path.splitext(original_name(path))[1].lower()
    if ext not in _TEXT and ext not in _STARTS_WITH:
        return None
    try:
        size = os.path.getsize(path)
        if size < MIN_SIZE:
            return None
        with open(path, "rb") as fh:
            first = fh.read(BLOCK)
            if ext in _STARTS_WITH:
                if first.startswith(_STARTS_WITH[ext]) or not _random(first):
                    return None
                return f"a {ext} file that no longer starts like one and is random data"
            # Some ransomware only encrypts parts of a file, to be faster
            blocks = [first]
            for position in (size // 2, size - BLOCK):
                if position >= BLOCK:
                    fh.seek(position)
                    blocks.append(fh.read(BLOCK))
    except OSError:
        return None
    return f"a {ext} file that contains random data" if any(map(_random, blocks)) else None
