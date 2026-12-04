"""Unit and adversarial tests for horizm (stdlib unittest, zero dependencies)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from horizm import SealError, run_verified_qa, seal_bundle, verify_bundle
from horizm.canonical import UTF8_BOM, CanonicalError, loads_strict_json, validate_relpath
from horizm.cli import main as cli_main


class TestCanonicalAndSafety(unittest.TestCase):
    def test_rejects_bom(self) -> None:
        with self.assertRaises(CanonicalError):
            loads_strict_json(UTF8_BOM + b'{"a":1}')

    def test_rejects_duplicate_keys(self) -> None:
        with self.assertRaises(CanonicalError):
            loads_strict_json(b'{"a":1,"a":2}')

    def test_rejects_nan(self) -> None:
        with self.assertRaises(CanonicalError):
            loads_strict_json(b'{"a":NaN}')

    def test_rejects_path_traversal(self) -> None:
        bad_paths = [
            "",
            "/etc/passwd",
            "../secret.txt",
            "a/../b.txt",
            "a\\b.txt",
            "C:foo.txt",
            "dir/./file.txt",
            "bad\x00name.txt",
        ]
        for bad in bad_paths:
            with self.subTest(bad=bad):
                with self.assertRaises(CanonicalError):
                    validate_relpath(bad)


class TestSealAndVerify(unittest.TestCase):
    def _make_sample_source(self, root: Path) -> Path:
        src = root / "src_exp"
        (src / "data").mkdir(parents=True)
        (src / "data" / "series.csv").write_text("t,y\n1,10.0\n2,11.5\n", encoding="utf-8")
        (src / "qa_check.py").write_text(
            "from pathlib import Path\n"
            "text = Path('data/series.csv').read_text(encoding='utf-8')\n"
            "assert '11.5' in text\n"
            "print('QA_OK: series verified')\n",
            encoding="utf-8",
        )
        return src

    def test_seal_and_verify_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            src = self._make_sample_source(tmp_path)
            target = tmp_path / "bundle_v1"

            receipt = seal_bundle(src, target, metadata={"experiment": "demo"}, qa_script="qa_check.py")
            self.assertEqual(receipt["file_count"], 2)

            res = verify_bundle(target)
            self.assertTrue(res.ok, res.errors)
            self.assertEqual(res.file_count, 2)
            self.assertEqual(res.manifest_sha256, receipt["manifest_sha256"])

    def test_refuses_overwrite_existing_target(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            src = self._make_sample_source(tmp_path)
            target = tmp_path / "bundle_v1"
            seal_bundle(src, target)

            with self.assertRaises(SealError):
                seal_bundle(src, target)

    def test_detects_tampered_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            src = self._make_sample_source(tmp_path)
            target = tmp_path / "bundle_v1"
            seal_bundle(src, target)

            (target / "data" / "series.csv").write_text("t,y\n1,99.0\n2,11.5\n", encoding="utf-8")
            res = verify_bundle(target)
            self.assertFalse(res.ok)
            self.assertTrue(any("SHA-256 mismatch" in e for e in res.errors))

    def test_detects_extra_and_missing_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            src = self._make_sample_source(tmp_path)
            target = tmp_path / "bundle_v1"
            seal_bundle(src, target)

            (target / "extra.txt").write_text("sneaky", encoding="utf-8")
            (target / "qa_check.py").unlink()

            res = verify_bundle(target)
            self.assertFalse(res.ok)
            self.assertTrue(any("Unexpected extra file" in e for e in res.errors))
            self.assertTrue(any("Missing sealed file" in e for e in res.errors))

    def test_detects_bom_and_duplicate_keys_in_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            src = self._make_sample_source(tmp_path)
            target = tmp_path / "bundle_v1"
            seal_bundle(src, target)

            manifest_path = target / "manifest.json"
            original = manifest_path.read_bytes()
            manifest_path.write_bytes(UTF8_BOM + original)
            res_bom = verify_bundle(target)
            self.assertFalse(res_bom.ok)
            self.assertTrue(any("BOM" in e for e in res_bom.errors))

            manifest_path.write_bytes(b'{"schema_version":1,"schema_version":1,"files":[]}\n')
            res_dup = verify_bundle(target)
            self.assertFalse(res_dup.ok)
            self.assertTrue(any("Duplicate JSON key" in e for e in res_dup.errors))


class TestIsolatedQARunnerAndCLI(unittest.TestCase):
    def test_run_verified_qa_pass_and_tamper_refusal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            src = tmp_path / "src"
            src.mkdir()
            (src / "qa.py").write_text("print('ALL_GOOD')\n", encoding="utf-8")
            target = tmp_path / "bundle"
            seal_bundle(src, target, qa_script="qa.py")

            qa_ok = run_verified_qa(target, timeout_seconds=10)
            self.assertTrue(qa_ok.ok, qa_ok.summary)
            self.assertEqual(qa_ok.returncode, 0)
            self.assertIn("ALL_GOOD", qa_ok.summary)

            # Tamper QA script -> must refuse execution
            (target / "qa.py").write_text("print('PWNED')\n", encoding="utf-8")
            qa_bad = run_verified_qa(target, timeout_seconds=10)
            self.assertFalse(qa_bad.ok)
            self.assertIsNone(qa_bad.returncode)
            self.assertNotIn("PWNED", qa_bad.summary)

    def test_run_verified_qa_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            src = tmp_path / "src"
            src.mkdir()
            (src / "slow_qa.py").write_text("import time\ntime.sleep(5)\n", encoding="utf-8")
            target = tmp_path / "bundle"
            seal_bundle(src, target, qa_script="slow_qa.py")

            res = run_verified_qa(target, timeout_seconds=1)
            self.assertFalse(res.ok)
            self.assertTrue(res.timed_out)

    def test_cli_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            src = tmp_path / "src"
            src.mkdir()
            (src / "qa.py").write_text("print('CLI_PASS')\n", encoding="utf-8")
            target = tmp_path / "bundle"

            self.assertEqual(
                cli_main(["seal", str(src), str(target), "--qa-script", "qa.py", "--meta", json.dumps({"v": 1})]),
                0,
            )
            self.assertEqual(cli_main(["verify", str(target), "--json"]), 0)
            self.assertEqual(cli_main(["run-qa", str(target), "--timeout", "10"]), 0)

    def test_run_verified_qa_with_relative_bundle_path(self) -> None:
        import os

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            src = tmp_path / "src"
            src.mkdir()
            (src / "qa.py").write_text("print('REL_PASS')\n", encoding="utf-8")
            target = tmp_path / "rel_bundle"
            seal_bundle(src, target, qa_script="qa.py")

            prev_cwd = Path.cwd()
            try:
                os.chdir(tmp_path)
                res = run_verified_qa(Path("rel_bundle"), timeout_seconds=10)
            finally:
                os.chdir(prev_cwd)

            self.assertTrue(res.ok, res.summary)
            self.assertIn("REL_PASS", res.summary)


if __name__ == "__main__":
    unittest.main()
