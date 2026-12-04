"""Canonical JSON serialization, strict parsing, hashing, and path safety."""

from __future__ import annotations

import hashlib
import json
import math
import os
import stat
from pathlib import Path
from typing import Any

UTF8_BOM = b"\xef\xbb\xbf"
MANIFEST_FILENAME = "manifest.json"
RECEIPT_FILENAME = "receipt.json"
RESERVED_ROOT_FILES = frozenset({MANIFEST_FILENAME, RECEIPT_FILENAME})


class CanonicalError(ValueError):
    """Raised when canonical JSON or path invariants are violated."""


def dumps_canonical(obj: Any) -> bytes:
    """Serialize an object to canonical UTF-8 JSON (no BOM, sorted keys, trailing LF)."""
    try:
        text = json.dumps(
            obj,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
        return (text + "\n").encode("utf-8")
    except (TypeError, ValueError, RecursionError) as exc:
        raise CanonicalError(f"Cannot serialize canonical JSON: {exc}") from exc


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise CanonicalError(f"Duplicate JSON key detected: {key!r}")
        result[key] = value
    return result


def _reject_non_finite(constant: str) -> Any:
    raise CanonicalError(f"Non-finite JSON constant not allowed: {constant!r}")


def _finite_float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise CanonicalError(f"Non-finite JSON number not allowed: {text!r}")
    return value


def loads_strict_json(raw: bytes, *, require_canonical: bool = False) -> Any:
    """Parse strict UTF-8 JSON without BOM, duplicate keys, or NaN/Infinity."""
    if raw.startswith(UTF8_BOM):
        raise CanonicalError("UTF-8 BOM is forbidden in canonical JSON.")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CanonicalError(f"Invalid UTF-8 encoding: {exc}") from exc
    try:
        obj = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_non_finite,
            parse_float=_finite_float,
        )
        canonical = dumps_canonical(obj)
        if require_canonical and canonical != raw:
            raise CanonicalError("JSON bytes are not canonical Horizm JSON.")
        return obj
    except CanonicalError:
        raise
    except (ValueError, RecursionError) as exc:
        raise CanonicalError(f"Invalid JSON syntax: {exc}") from exc


def sha256_bytes(data: bytes) -> str:
    """Return lowercase hex SHA-256 digest of bytes."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path, chunk_size: int = 65536) -> str:
    """Return lowercase hex SHA-256 digest of a regular file."""
    require_regular_file(path)
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def is_symlink_or_reparse(path: Path) -> bool:
    """Return True if path is a symlink or Windows reparse point."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    return _is_link_stat(st)


def _is_link_stat(st: os.stat_result) -> bool:
    if stat.S_ISLNK(st.st_mode):
        return True
    file_attrs = getattr(st, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    if reparse_flag and (file_attrs & reparse_flag):
        return True
    return False


def validate_relpath(relpath: str) -> str:
    """Validate a POSIX-style relative path against traversal and invalid segments."""
    if not isinstance(relpath, str) or not relpath:
        raise CanonicalError("Relative path must be a non-empty string.")
    if "\x00" in relpath or "\\" in relpath:
        raise CanonicalError(f"Forbidden character in relative path: {relpath!r}")
    if relpath.startswith("/") or relpath.endswith("/"):
        raise CanonicalError(f"Path must be relative without leading/trailing slash: {relpath!r}")
    if ":" in relpath:
        raise CanonicalError(f"Drive or stream colon forbidden in relative path: {relpath!r}")

    parts = relpath.split("/")
    for part in parts:
        if part in ("", ".", ".."):
            raise CanonicalError(f"Path traversal or empty segment forbidden: {relpath!r}")
        if any(ord(ch) < 32 for ch in part):
            raise CanonicalError(f"Control character forbidden in relative path: {relpath!r}")
        if any(ch in '<>"|?*' for ch in part) or part.endswith((" ", ".")):
            raise CanonicalError(f"Non-portable path segment: {part!r}")
        stem = part.split(".", 1)[0].rstrip(" ").upper()
        if stem in {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"} or (
            len(stem) == 4 and stem[:3] in {"COM", "LPT"} and stem[3] in "123456789¹²³"
        ):
            raise CanonicalError(f"Reserved Windows device name: {part!r}")
    return relpath


def require_regular_file(path: Path) -> os.stat_result:
    st = os.lstat(path)
    if _is_link_stat(st) or not stat.S_ISREG(st.st_mode):
        raise CanonicalError(f"Non-regular or symlink/reparse file forbidden: {path}")
    return st


def read_regular_bytes(path: Path) -> bytes:
    require_regular_file(path)
    return path.read_bytes()


def walk_regular_files(root: Path, *, allow_bundle_metadata: bool = False) -> list[tuple[str, Path]]:
    """Enumerate a stable tree; never silently ignore walk errors or unsafe entries."""
    def onerror(exc: OSError) -> None:
        raise exc

    st = os.lstat(root)
    if _is_link_stat(st) or not stat.S_ISDIR(st.st_mode):
        raise CanonicalError(f"Root must be a real directory: {root}")
    found: list[tuple[str, Path]] = []
    seen: dict[str, str] = {}
    for parent, dirs, files in os.walk(root, followlinks=False, onerror=onerror):
        for name, directory in [(n, True) for n in dirs] + [(n, False) for n in files]:
            path = Path(parent) / name
            rel = validate_relpath(path.relative_to(root).as_posix())
            folded = rel.casefold()
            if folded in seen:
                raise CanonicalError(f"Case-insensitive path collision: {seen[folded]!r} vs {rel!r}")
            seen[folded] = rel
            if folded in RESERVED_ROOT_FILES:
                if not allow_bundle_metadata or directory or rel != folded:
                    raise CanonicalError(f"Reserved root path: {rel}")
            if directory:
                ds = os.lstat(path)
                if _is_link_stat(ds) or not stat.S_ISDIR(ds.st_mode):
                    raise CanonicalError(f"Symlink/reparse or non-directory forbidden: {rel}")
            else:
                require_regular_file(path)
                if rel not in RESERVED_ROOT_FILES:
                    found.append((rel, path))
    return sorted(found)
