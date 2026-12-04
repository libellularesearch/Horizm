"""100% static verification of sealed bundles (executes nothing)."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .canonical import (
    MANIFEST_FILENAME,
    RECEIPT_FILENAME,
    RESERVED_ROOT_FILES,
    CanonicalError,
    read_regular_bytes,
    require_regular_file,
    walk_regular_files,
    loads_strict_json,
    sha256_bytes,
    sha256_file,
    validate_relpath,
)


@dataclass(frozen=True)
class VerificationResult:
    ok: bool
    errors: list[str] = field(default_factory=list)
    file_count: int = 0
    manifest_sha256: str | None = None


def _is_valid_sha256(value: Any) -> bool:
    if not isinstance(value, str) or len(value) != 64:
        return False
    return all(ch in "0123456789abcdef" for ch in value)


def verify_bundle(bundle_dir: Path, *, expected_manifest_sha256: str | None = None) -> VerificationResult:
    """Verify a stable bundle without execution; optionally pin an external manifest digest."""
    if expected_manifest_sha256 is not None and not _is_valid_sha256(expected_manifest_sha256):
        return VerificationResult(False, ["Expected manifest SHA-256 must be 64 lowercase hexadecimal characters."])
    try:
        return _verify_bundle(Path(bundle_dir), expected_manifest_sha256)
    except (OSError, CanonicalError, RecursionError) as exc:
        return VerificationResult(False, [f"Verification could not complete: {exc}"])


def _verify_bundle(bundle_dir: Path, expected_manifest_sha256: str | None) -> VerificationResult:
    errors: list[str] = []
    actual_files = dict(walk_regular_files(bundle_dir, allow_bundle_metadata=True))
    manifest_raw = read_regular_bytes(bundle_dir / MANIFEST_FILENAME)
    receipt_raw = read_regular_bytes(bundle_dir / RECEIPT_FILENAME)
    manifest_sha256 = sha256_bytes(manifest_raw)
    if expected_manifest_sha256 is not None and manifest_sha256 != expected_manifest_sha256:
        errors.append("Manifest SHA-256 does not match external expected digest.")

    try:
        manifest = loads_strict_json(manifest_raw, require_canonical=True)
    except CanonicalError as exc:
        return VerificationResult(ok=False, errors=[f"Invalid manifest.json: {exc}"])

    try:
        receipt = loads_strict_json(receipt_raw, require_canonical=True)
    except CanonicalError as exc:
        return VerificationResult(ok=False, errors=[f"Invalid receipt.json: {exc}"])

    if not isinstance(manifest, dict):
        return VerificationResult(ok=False, errors=["manifest.json root must be a JSON object."])
    if not isinstance(receipt, dict):
        return VerificationResult(ok=False, errors=["receipt.json root must be a JSON object."])

    if type(manifest.get("schema_version")) is not int or manifest["schema_version"] != 1:
        errors.append(f"Unsupported manifest schema_version: {manifest.get('schema_version')!r}")
    if type(receipt.get("schema_version")) is not int or receipt["schema_version"] != 1:
        errors.append(f"Unsupported receipt schema_version: {receipt.get('schema_version')!r}")

    if receipt.get("manifest_sha256") != manifest_sha256:
        errors.append("Receipt manifest_sha256 does not match manifest.json.")

    if not isinstance(manifest.get("metadata"), dict):
        errors.append("manifest.json 'metadata' must be an object.")
    if set(manifest) - {"schema_version", "files", "metadata", "qa"}:
        errors.append("Unexpected manifest fields.")
    if set(receipt) != {"schema_version", "manifest_sha256", "file_count", "total_bytes"}:
        errors.append("Invalid receipt fields.")
    files_spec = manifest.get("files")
    if not isinstance(files_spec, list):
        errors.append("manifest.json 'files' must be a list.")
        return VerificationResult(ok=False, errors=errors, manifest_sha256=manifest_sha256)

    expected_files: dict[str, tuple[str, int]] = {}
    expected_casefold: dict[str, str] = {}
    expected_dirs: dict[str, str] = {}
    total_expected_bytes = 0

    for idx, entry in enumerate(files_spec):
        if not isinstance(entry, dict):
            errors.append(f"files[{idx}] must be an object.")
            continue
        rel = entry.get("path")
        digest = entry.get("sha256")
        size = entry.get("size")

        try:
            validate_relpath(rel)
        except CanonicalError as exc:
            errors.append(f"files[{idx}] invalid path: {exc}")
            continue

        if rel.split("/")[0].casefold() in RESERVED_ROOT_FILES:
            errors.append(f"files[{idx}] references reserved file: {rel}")
            continue
        if rel in expected_files:
            errors.append(f"Duplicate path in manifest: {rel!r}")
            continue
        folded = rel.casefold()
        if folded in expected_casefold:
            errors.append(f"Case-insensitive collision in manifest: {expected_casefold[folded]!r} vs {rel!r}")
            continue
        if not _is_valid_sha256(digest):
            errors.append(f"files[{idx}] invalid sha256: {digest!r}")
            continue
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            errors.append(f"files[{idx}] invalid size: {size!r}")
            continue

        if set(entry) != {"path", "sha256", "size"}:
            errors.append(f"files[{idx}] unexpected fields.")
        parts = rel.split("/")
        for n in range(1, len(parts)):
            prefix = "/".join(parts[:n])
            old = expected_dirs.setdefault(prefix.casefold(), prefix)
            if old != prefix:
                errors.append(f"Case-insensitive directory collision in manifest: {old!r} vs {prefix!r}")
        expected_casefold[folded] = rel
        expected_files[rel] = (digest, size)
        total_expected_bytes += size

    if expected_dirs.keys() & expected_casefold.keys():
        errors.append("File/directory path collision in manifest.")

    # Compare sets
    missing = sorted(set(expected_files) - set(actual_files))
    extra = sorted(set(actual_files) - set(expected_files))
    for rel in missing:
        errors.append(f"Missing sealed file: {rel}")
    for rel in extra:
        errors.append(f"Unexpected extra file in bundle: {rel}")

    # Verify sizes and SHA-256 digests
    for rel, (expected_sha, expected_size) in expected_files.items():
        fpath = actual_files.get(rel)
        if fpath is None:
            continue
        actual_size = require_regular_file(fpath).st_size
        if actual_size != expected_size:
            errors.append(f"Size mismatch for {rel}: expected {expected_size}, got {actual_size}")
            continue
        actual_sha = sha256_file(fpath)
        if actual_sha != expected_sha:
            errors.append(f"SHA-256 mismatch for {rel}: expected {expected_sha}, got {actual_sha}")

    # Verify receipt counts
    if type(receipt.get("file_count")) is not int or receipt["file_count"] != len(expected_files):
        errors.append(
            f"Receipt file_count mismatch: expected {len(expected_files)}, got {receipt.get('file_count')!r}"
        )
    if type(receipt.get("total_bytes")) is not int or receipt["total_bytes"] != total_expected_bytes:
        errors.append(
            f"Receipt total_bytes mismatch: expected {total_expected_bytes}, got {receipt.get('total_bytes')!r}"
        )

    # Verify optional QA block
    if "qa" in manifest:
        qa = manifest["qa"]
        if not isinstance(qa, dict):
            errors.append("manifest.json 'qa' must be an object.")
        else:
            qa_script = qa.get("script")
            qa_sha = qa.get("sha256")
            if set(qa) != {"script", "sha256"}:
                errors.append("Invalid QA fields.")
            if not isinstance(qa_script, str) or not _is_valid_sha256(qa_sha):
                errors.append("QA script must be a string and sha256 a lowercase SHA-256 digest.")
            elif qa_script not in expected_files:
                errors.append(f"QA script not present in manifest files: {qa_script!r}")
            elif expected_files[qa_script][0] != qa_sha:
                errors.append("QA script sha256 in manifest does not match file entry.")

    return VerificationResult(
        ok=len(errors) == 0,
        errors=errors,
        file_count=len(expected_files),
        manifest_sha256=manifest_sha256,
    )
