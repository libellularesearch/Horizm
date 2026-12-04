"""Trusted QA runner with pre/post integrity checks; not a sandbox."""

from __future__ import annotations

import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from .canonical import CanonicalError, MANIFEST_FILENAME, loads_strict_json, read_regular_bytes, sha256_bytes, sha256_file
from .verifier import verify_bundle


@dataclass(frozen=True)
class QAResult:
    ok: bool
    returncode: int | None
    timed_out: bool
    summary: str
    script_sha256: str | None = None


def _summarize_output(stdout: str, stderr: str, max_chars: int) -> str:
    parts: list[str] = []
    if stdout.strip():
        parts.append(f"STDOUT:\n{stdout.strip()}")
    if stderr.strip():
        parts.append(f"STDERR:\n{stderr.strip()}")
    combined = "\n\n".join(parts)
    if len(combined) > max_chars:
        return combined[:max_chars] + "\n...[truncated]"
    return combined or "(no output)"


def run_verified_qa(
    bundle_dir: Path,
    *,
    timeout_seconds: int = 30,
    max_output_chars: int = 2000,
) -> QAResult:
    """Execute only trusted code with caller permissions, checking integrity before/after.

    -I limits interpreter configuration, not filesystem or network access.
    A call is explicit consent to execute; no rollback or confinement is provided.
    """
    if type(timeout_seconds) is not int or timeout_seconds <= 0 or type(max_output_chars) is not int or max_output_chars < 0:
        return QAResult(False, None, False, "Invalid QA timeout or output summary limit.")
    bundle_dir = Path(bundle_dir)
    verification = verify_bundle(bundle_dir)
    if not verification.ok:
        return QAResult(
            ok=False,
            returncode=None,
            timed_out=False,
            summary="Bundle verification failed; refusing to execute QA:\n"
            + "\n".join(f"- {e}" for e in verification.errors),
        )

    try:
        raw = read_regular_bytes(bundle_dir / MANIFEST_FILENAME)
        if sha256_bytes(raw) != verification.manifest_sha256:
            return QAResult(False, None, False, "Manifest changed before QA; refusing execution.")
        manifest = loads_strict_json(raw, require_canonical=True)
        qa_block = manifest.get("qa")
        if not qa_block:
            return QAResult(False, None, False, "No QA script declared in manifest.json.")
        script_path = bundle_dir / Path(*qa_block["script"].split("/"))
        actual_sha = sha256_file(script_path)
        if actual_sha != qa_block["sha256"]:
            return QAResult(False, None, False, "QA script SHA-256 changed before execution; aborting.")
    except (OSError, CanonicalError) as exc:
        return QAResult(False, None, False, f"QA preflight failed: {exc}")

    cmd = [sys.executable, "-B", "-I", str(script_path.absolute())]
    code = None
    timed_out = False
    try:
        proc = subprocess.run(
            cmd, cwd=str(bundle_dir), shell=False, capture_output=True,
            encoding="utf-8", errors="replace", timeout=timeout_seconds, check=False,
        )
        code = proc.returncode
        summary = _summarize_output(proc.stdout, proc.stderr, max_output_chars)
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        out = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        summary = f"QA timed out after {timeout_seconds}s.\n{_summarize_output(out, err, max_output_chars)}"
    except OSError as exc:
        summary = f"QA execution failed: {exc}"

    # Pin the original digest: a rewritten manifest AND receipt must not pass.
    post = verify_bundle(bundle_dir, expected_manifest_sha256=verification.manifest_sha256)
    if not post.ok:
        summary += "\nPost-QA integrity FAILED:\n" + "\n".join(f"- {e}" for e in post.errors)
    else:
        summary += "\nPost-QA integrity verified."
    return QAResult(code == 0 and not timed_out and post.ok, code, timed_out, summary, actual_sha)
