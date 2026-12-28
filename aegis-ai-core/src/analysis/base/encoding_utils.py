"""Unified UTF-8 byte offset / character / LSP UTF-16 column conversion helpers (WP8).

Rule:
- Never slice a Python ``str`` using Tree-sitter UTF-8 byte offsets (``start_byte`` / ``end_byte``).
  Either slice ``bytes`` first and decode via :func:`slice_utf8_bytes`, or convert byte offsets to
  Python character offsets via :func:`byte_offset_to_char_offset`.
- LSP positions use UTF-16 code units by default; convert Tree-sitter / Python AST UTF-8 byte
  columns via :func:`byte_col_to_utf16_col`.
"""

from __future__ import annotations


def slice_utf8_bytes(source_bytes: bytes, start_byte: int, end_byte: int) -> str:
    """Slice UTF-8 encoded source bytes safely and decode to ``str``."""
    length = len(source_bytes)
    safe_start = max(0, min(start_byte, length))
    safe_end = max(safe_start, min(end_byte, length))
    return source_bytes[safe_start:safe_end].decode("utf-8", errors="replace")


def byte_offset_to_char_offset(source: str, byte_offset: int) -> int:
    """Convert a 0-based UTF-8 byte offset in ``source`` to a Python ``str`` character index."""
    if byte_offset <= 0:
        return 0
    source_bytes = source.encode("utf-8")
    clamped = min(byte_offset, len(source_bytes))
    return len(source_bytes[:clamped].decode("utf-8", errors="ignore"))


def byte_col_to_char_col(line_text: str, byte_col: int) -> int:
    """Convert a 0-based UTF-8 byte column within a single line to a Python ``str`` character column."""
    if byte_col <= 0:
        return 0
    line_bytes = line_text.encode("utf-8")
    clamped = min(byte_col, len(line_bytes))
    return len(line_bytes[:clamped].decode("utf-8", errors="ignore"))


def char_col_to_utf16_col(line_text: str, char_col: int) -> int:
    """Convert a 0-based Python ``str`` character column within a line to an LSP UTF-16 code-unit column."""
    if char_col <= 0:
        return 0
    prefix = line_text[: min(char_col, len(line_text))]
    return len(prefix.encode("utf-16-le")) // 2


def byte_col_to_utf16_col(line_text: str, byte_col: int) -> int:
    """Convert a 0-based UTF-8 byte column (Tree-sitter / Python AST) to an LSP UTF-16 column."""
    if byte_col <= 0:
        return 0
    line_bytes = line_text.encode("utf-8")
    clamped = min(byte_col, len(line_bytes))
    prefix = line_bytes[:clamped].decode("utf-8", errors="ignore")
    return len(prefix.encode("utf-16-le")) // 2


def utf16_col_to_char_col(line_text: str, utf16_col: int) -> int:
    """Convert a 0-based LSP UTF-16 code-unit column within a line back to a Python ``str`` index."""
    if utf16_col <= 0:
        return 0
    units = 0
    for idx, ch in enumerate(line_text):
        if units >= utf16_col:
            return idx
        units += 2 if ord(ch) > 0xFFFF else 1
    return len(line_text)


def line_utf16_length(line_text: str) -> int:
    """Return the length of a single line in LSP UTF-16 code units."""
    return len(line_text.encode("utf-16-le")) // 2


__all__ = [
    "byte_col_to_char_col",
    "byte_col_to_utf16_col",
    "byte_offset_to_char_offset",
    "char_col_to_utf16_col",
    "line_utf16_length",
    "slice_utf8_bytes",
    "utf16_col_to_char_col",
]
