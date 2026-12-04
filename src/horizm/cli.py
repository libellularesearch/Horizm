"""Command-line interface for horizm."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from .canonical import CanonicalError, loads_strict_json
from .qa_runner import run_verified_qa
from .sealer import SealError, seal_bundle
from .verifier import verify_bundle


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="horizm",
        description="Deterministic artifact sealing, static verification, and trusted QA (not a sandbox).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_seal = sub.add_parser("seal", help="Atomically seal a source directory into a new bundle.")
    p_seal.add_argument("source", type=Path, help="Source directory to seal.")
    p_seal.add_argument("target", type=Path, help="New target bundle directory (must not exist).")
    p_seal.add_argument("--qa-script", type=str, default=None, help="Relative POSIX path to QA script inside source.")
    p_seal.add_argument("--meta", type=str, default=None, help="Optional JSON object string for manifest metadata.")
    p_seal.add_argument("--json", action="store_true", dest="as_json", help="Emit machine-readable JSON.")

    p_verify = sub.add_parser("verify", help="Statically verify a sealed bundle (executes nothing).")
    p_verify.add_argument("bundle", type=Path, help="Path to sealed bundle directory.")
    p_verify.add_argument("--expected-manifest-sha256", help="Trusted external lowercase SHA-256 digest of manifest.json.")
    p_verify.add_argument("--json", action="store_true", dest="as_json", help="Emit machine-readable JSON.")

    p_qa = sub.add_parser("run-qa", help="Verify a bundle and run its declared trusted QA script with caller permissions (not a sandbox).")
    p_qa.add_argument("bundle", type=Path, help="Path to sealed bundle directory.")
    p_qa.add_argument("--timeout", type=int, default=30, help="Execution timeout in seconds (default: 30).")
    p_qa.add_argument("--json", action="store_true", dest="as_json", help="Emit machine-readable JSON.")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "seal":
        metadata = None
        if args.meta is not None:
            try:
                metadata = loads_strict_json(args.meta.encode("utf-8"))
            except (CanonicalError, UnicodeError) as exc:
                print(f"ERROR: invalid --meta JSON: {exc}", file=sys.stderr)
                return 2
        try:
            receipt = seal_bundle(args.source, args.target, metadata=metadata, qa_script=args.qa_script)
        except SealError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        if args.as_json:
            print(json.dumps({"ok": True, "receipt": receipt}, sort_keys=True))
        else:
            print(f"SEALED: {args.target} ({receipt['file_count']} files, {receipt['total_bytes']} bytes)")
            print(f"MANIFEST SHA-256: {receipt['manifest_sha256']}")
        return 0

    if args.command == "verify":
        res = verify_bundle(args.bundle, expected_manifest_sha256=args.expected_manifest_sha256)
        if args.as_json:
            print(
                json.dumps(
                    {
                        "ok": res.ok,
                        "file_count": res.file_count,
                        "manifest_sha256": res.manifest_sha256,
                        "errors": res.errors,
                    },
                    sort_keys=True,
                )
            )
        elif res.ok:
            print(f"VERIFIED OK: {args.bundle} ({res.file_count} files)")
            print(f"MANIFEST SHA-256: {res.manifest_sha256}")
        else:
            print(f"VERIFICATION FAILED: {args.bundle}", file=sys.stderr)
            for err in res.errors:
                print(f"  - {err}", file=sys.stderr)
        return 0 if res.ok else 1

    if args.command == "run-qa":
        print("WARNING: run-qa executes trusted code with your permissions; not a sandbox.", file=sys.stderr)
        res = run_verified_qa(args.bundle, timeout_seconds=args.timeout)
        if args.as_json:
            print(
                json.dumps(
                    {
                        "ok": res.ok,
                        "returncode": res.returncode,
                        "timed_out": res.timed_out,
                        "script_sha256": res.script_sha256,
                        "summary": res.summary,
                    },
                    sort_keys=True,
                )
            )
        else:
            status = "PASS" if res.ok else ("TIMEOUT" if res.timed_out else "FAIL")
            print(f"QA {status} (returncode={res.returncode})")
            print(res.summary)
        return 0 if res.ok else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
