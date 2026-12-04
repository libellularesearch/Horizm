"""Atomic deterministic bundle sealing with canonical manifest and receipt."""

from __future__ import annotations

import os
import ctypes
import sys
import shutil
import uuid
from pathlib import Path
from typing import Any

from .canonical import (
    MANIFEST_FILENAME,
    RECEIPT_FILENAME,
    CanonicalError,
    require_regular_file,
    walk_regular_files,
    dumps_canonical,
    is_symlink_or_reparse,
    sha256_bytes,
    sha256_file,
    validate_relpath,
)


class SealError(RuntimeError):
    """Raised when a bundle cannot be sealed safely."""


def _collect_source_files(source_dir: Path) -> list[tuple[str, Path]]:
    return walk_regular_files(source_dir)


def _promote_noreplace(source: Path, target: Path) -> None:
    """Atomic exclusive promotion. No check-then-rename fallback on POSIX."""
    if sys.platform == "win32":
        os.rename(source, target)
        return
    if not (sys.platform.startswith("linux") or sys.platform == "darwin"):
        raise SealError(f"Atomic no-replace promotion unsupported on {sys.platform}.")
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        if sys.platform.startswith("linux"):
            rename = libc.renameat2
            rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
            rename.restype = ctypes.c_int
            rc = rename(-100, os.fsencode(source), -100, os.fsencode(target), 1)  # AT_FDCWD, RENAME_NOREPLACE
        else:
            rename = libc.renamex_np
            rename.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]
            rename.restype = ctypes.c_int
            rc = rename(os.fsencode(source), os.fsencode(target), 0x00000004)  # RENAME_EXCL
    except (AttributeError, OSError, TypeError) as exc:
        raise SealError(f"Atomic no-replace promotion unavailable: {exc}") from exc
    if rc != 0:
        err = ctypes.get_errno()
        raise SealError(f"Atomic no-replace promotion failed: errno {err}: {os.strerror(err)}")


def _seal_bundle(
    source_dir: Path,
    target_dir: Path,
    *,
    metadata: dict[str, Any] | None = None,
    qa_script: str | None = None,
) -> dict[str, Any]:
    """Seal source_dir into a brand-new target_dir atomically.

    Never overwrites an existing target_dir. Stages files into a sibling
    temporary directory, writes canonical manifest.json and receipt.json,
    and promotes the staging directory exclusively.
    """
    source_dir = Path(source_dir)
    target_dir = Path(target_dir)

    if target_dir.exists() or is_symlink_or_reparse(target_dir):
        raise SealError(f"Target directory already exists (overwriting is forbidden): {target_dir}")

    if metadata is not None and not isinstance(metadata, dict):
        raise SealError("metadata must be a JSON-serializable dict or None.")

    source_files = _collect_source_files(source_dir)

    target_dir.parent.mkdir(parents=True, exist_ok=True)
    staging_dir = target_dir.parent / f".{target_dir.name}.staging-{uuid.uuid4().hex}"
    staging_dir.mkdir(parents=False, exist_ok=False)

    try:
        file_entries: list[dict[str, Any]] = []
        total_bytes = 0
        sha_by_rel: dict[str, str] = {}

        for rel, src_path in source_files:
            dst_path = staging_dir / Path(*rel.split("/"))
            dst_path.parent.mkdir(parents=True, exist_ok=True)
            require_regular_file(src_path)
            shutil.copyfile(src_path, dst_path)

            size = dst_path.stat().st_size
            digest = sha256_file(dst_path)
            total_bytes += size
            sha_by_rel[rel] = digest
            file_entries.append({"path": rel, "sha256": digest, "size": size})

        qa_block: dict[str, str] | None = None
        if qa_script is not None:
            normalized_qa = validate_relpath(qa_script)
            if normalized_qa not in sha_by_rel:
                raise SealError(f"QA script not found in sealed files: {normalized_qa!r}")
            qa_block = {"script": normalized_qa, "sha256": sha_by_rel[normalized_qa]}

        manifest: dict[str, Any] = {
            "schema_version": 1,
            "files": file_entries,
            "metadata": metadata or {},
        }
        if qa_block is not None:
            manifest["qa"] = qa_block

        manifest_bytes = dumps_canonical(manifest)
        manifest_sha256 = sha256_bytes(manifest_bytes)
        (staging_dir / MANIFEST_FILENAME).write_bytes(manifest_bytes)

        receipt: dict[str, Any] = {
            "schema_version": 1,
            "manifest_sha256": manifest_sha256,
            "file_count": len(file_entries),
            "total_bytes": total_bytes,
        }
        receipt_bytes = dumps_canonical(receipt)
        (staging_dir / RECEIPT_FILENAME).write_bytes(receipt_bytes)

        _promote_noreplace(staging_dir, target_dir)
        return receipt
    except Exception:
        shutil.rmtree(staging_dir, ignore_errors=True)
        raise


def seal_bundle(
    source_dir: Path,
    target_dir: Path,
    *,
    metadata: dict[str, Any] | None = None,
    qa_script: str | None = None,
) -> dict[str, Any]:
    """Seal a stable source tree into a new directory, without replacing a target."""
    try:
        return _seal_bundle(source_dir, target_dir, metadata=metadata, qa_script=qa_script)
    except (CanonicalError, OSError, RecursionError) as exc:
        raise SealError(str(exc)) from exc
