"""Focused negative controls from REVISION_HORIZM_R01 (no external data)."""
from __future__ import annotations

import contextlib
import ctypes
import errno
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from horizm import SealError, run_verified_qa, seal_bundle, verify_bundle
from horizm import sealer
from horizm.canonical import CanonicalError, dumps_canonical, loads_strict_json, sha256_bytes, validate_relpath
from horizm.cli import main as cli_main


class RegressionR01(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.src = self.root / 'source'
        self.src.mkdir()
        (self.src / 'data.txt').write_bytes(b'old')
        self.bundle = self.root / 'bundle'

    def seal(self, script=None):
        if script is not None:
            (self.src / 'qa.py').write_text(script, encoding='utf-8')
        return seal_bundle(self.src, self.bundle, qa_script='qa.py' if script is not None else None)

    def rewrite(self, *, manifest=None, raw=None, receipt_update=None, receipt_raw=None):
        mp = self.bundle / 'manifest.json'
        rp = self.bundle / 'receipt.json'
        if manifest is not None:
            raw = dumps_canonical(manifest)
        if raw is not None:
            mp.write_bytes(raw)
        receipt = json.loads(rp.read_bytes())
        receipt['manifest_sha256'] = sha256_bytes(mp.read_bytes())
        if receipt_update:
            receipt.update(receipt_update)
        rp.write_bytes(dumps_canonical(receipt) if receipt_raw is None else receipt_raw)

    def test_overflow_constants_and_surrogates(self):
        for raw in (b'{"x":1e400}', b'{"x":-1e400}', b'{"x":NaN}', b'{"x":Infinity}', b'{"x":-Infinity}', b'{"x":"\\ud800"}'):
            with self.subTest(raw=raw), self.assertRaises(CanonicalError):
                loads_strict_json(raw)

    def test_noncanonical_manifest(self):
        self.seal()
        raw = json.dumps(json.loads((self.bundle / 'manifest.json').read_bytes()), indent=2).encode()
        self.rewrite(raw=raw)
        self.assertFalse(verify_bundle(self.bundle).ok)

    def test_noncanonical_receipt(self):
        self.seal()
        raw = json.dumps(json.loads((self.bundle / 'receipt.json').read_bytes()), indent=2).encode()
        self.rewrite(receipt_raw=raw)
        self.assertFalse(verify_bundle(self.bundle).ok)

    def test_overflow_in_sealed_metadata(self):
        self.seal()
        raw = (self.bundle / 'manifest.json').read_bytes().replace(b'"metadata":{}', b'"metadata":{"x":1e400}')
        self.rewrite(raw=raw)
        self.assertFalse(verify_bundle(self.bundle).ok)

    def test_manifest_integer_types(self):
        self.seal()
        original = json.loads((self.bundle / 'manifest.json').read_bytes())
        for field, val in [('schema_version', True), ('schema_version', 1.0), ('size', True), ('size', 3.0)]:
            with self.subTest(field=field, value=val):
                m = json.loads(json.dumps(original))
                if field == 'size':
                    m['files'][0][field] = val
                else:
                    m[field] = val
                self.rewrite(manifest=m)
                self.assertFalse(verify_bundle(self.bundle).ok)

    def test_receipt_integer_types(self):
        self.seal()
        original = (self.bundle / 'receipt.json').read_bytes()
        for key, val in [('schema_version', True), ('schema_version', 1.0), ('file_count', True), ('file_count', 1.0), ('total_bytes', 3.0)]:
            with self.subTest(key=key, val=val):
                (self.bundle / 'receipt.json').write_bytes(original)
                self.rewrite(receipt_update={key: val})
                self.assertFalse(verify_bundle(self.bundle).ok)
        # Empty bundle: False == 0 must not be accepted as a byte count.
        (self.src / 'data.txt').unlink()
        empty = self.root / 'empty'
        seal_bundle(self.src, empty)
        r = json.loads((empty / 'receipt.json').read_bytes())
        r['total_bytes'] = False
        (empty / 'receipt.json').write_bytes(dumps_canonical(r))
        self.assertFalse(verify_bundle(empty).ok)

    def test_invalid_qa_types_controlled(self):
        self.seal('print("not to be executed")')
        original = json.loads((self.bundle / 'manifest.json').read_bytes())
        sha = original['qa']['sha256']
        for qa in (None, [], {}, {'script': [], 'sha256': sha}, {'script': {}, 'sha256': sha}, {'script': True, 'sha256': sha}, {'script': 'qa.py', 'sha256': []}, {'script': 'qa.py', 'sha256': sha, 'other': 1}):
            with self.subTest(qa=qa):
                m = dict(original, qa=qa)
                self.rewrite(manifest=m)
                self.assertFalse(verify_bundle(self.bundle).ok)
                self.assertIsNone(run_verified_qa(self.bundle).returncode)

    def test_metadata_cli_invalid_and_valid(self):
        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            for meta in ('{"x":1e400}', '{"x":NaN}', '{"x":1,"x":2}', '[]', '{"x":"\\ud800"}'):
                with self.subTest(meta=meta):
                    self.assertEqual(cli_main(['seal', str(self.src), str(self.bundle), '--meta', meta]), 2)
                    self.assertFalse(self.bundle.exists())
            self.assertEqual(cli_main(['seal', str(self.src), str(self.bundle), '--meta', '{ "x": 1 }']), 0)

    def test_external_digest_rejects_joint_rewrite(self):
        receipt = self.seal()
        digest = receipt['manifest_sha256']
        self.assertTrue(verify_bundle(self.bundle, expected_manifest_sha256=digest).ok)
        (self.bundle / 'data.txt').write_bytes(b'new')
        m = json.loads((self.bundle / 'manifest.json').read_bytes())
        m['files'][0]['sha256'] = sha256_bytes(b'new')
        self.rewrite(manifest=m)
        self.assertTrue(verify_bundle(self.bundle).ok)  # consistency only
        self.assertFalse(verify_bundle(self.bundle, expected_manifest_sha256=digest).ok)
        self.assertFalse(verify_bundle(self.bundle, expected_manifest_sha256='bad').ok)
        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli_main(['verify', str(self.bundle), '--expected-manifest-sha256', digest]), 1)
            self.assertEqual(cli_main(['verify', str(self.bundle), '--expected-manifest-sha256', sha256_bytes((self.bundle / 'manifest.json').read_bytes())]), 0)

    def test_qa_postcheck_and_no_sandbox(self):
        self.seal('from pathlib import Path\nPath("data.txt").write_bytes(b"new")\nPath("../marker").write_bytes(b"outside")\n')
        result = run_verified_qa(self.bundle)
        self.assertEqual(result.returncode, 0)
        self.assertFalse(result.ok)
        self.assertIn('Post-QA integrity FAILED', result.summary)
        self.assertTrue((self.root / 'marker').exists())  # intentionally demonstrate no confinement

    def test_qa_joint_rewrite_postcheck(self):
        self.seal('''from pathlib import Path
import hashlib, json
def dump(x): return (json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=False)+"\\n").encode()
Path("data.txt").write_bytes(b"new")
m=json.loads(Path("manifest.json").read_bytes())
for f in m["files"]:
    if f["path"] == "data.txt": f["sha256"]=hashlib.sha256(b"new").hexdigest()
raw=dump(m)
Path("manifest.json").write_bytes(raw)
r=json.loads(Path("receipt.json").read_bytes())
r["manifest_sha256"]=hashlib.sha256(raw).hexdigest()
Path("receipt.json").write_bytes(dump(r))
''')
        result = run_verified_qa(self.bundle)
        self.assertFalse(result.ok)
        self.assertEqual(result.returncode, 0)
        self.assertIn('external expected digest', result.summary)
        self.assertTrue(verify_bundle(self.bundle).ok)

    def test_qa_failed_exit_still_checks_integrity(self):
        self.seal('from pathlib import Path\nPath("data.txt").write_bytes(b"new")\nraise SystemExit(2)\n')
        result = run_verified_qa(self.bundle)
        self.assertEqual(result.returncode, 2)
        self.assertFalse(result.ok)
        self.assertIn('Post-QA integrity FAILED', result.summary)

    def test_qa_timeout_still_checks_integrity(self):
        self.seal('from pathlib import Path\nimport time\nPath("data.txt").write_bytes(b"new")\ntime.sleep(10)\n')
        result = run_verified_qa(self.bundle, timeout_seconds=2)
        self.assertTrue(result.timed_out)
        self.assertFalse(result.ok)
        self.assertIn('Post-QA integrity FAILED', result.summary)

    def test_promotion_race_empty_directory(self):
        self._race('empty')

    def test_promotion_race_nonempty_directory(self):
        self._race('nonempty')

    def test_promotion_race_regular_file(self):
        self._race('file')

    def test_promotion_race_symlink(self):
        self._race('symlink')

    def _race(self, kind):
        native = sealer._promote_noreplace
        before = []
        other = self.root / 'other'
        other.mkdir()
        def inject(staging, target):
            if kind in ('empty', 'nonempty'):
                target.mkdir()
                if kind == 'nonempty': (target / 'keep').write_bytes(b'keep')
            elif kind == 'file':
                target.write_bytes(b'keep')
            else:
                try: target.symlink_to(other, target_is_directory=True)
                except (OSError, NotImplementedError): self.skipTest('Symlink unavailable in this environment')
            before.append(target.lstat().st_ino)
            native(staging, target)
        with patch.object(sealer, '_promote_noreplace', side_effect=inject):
            with self.assertRaises(SealError): self.seal()
        self.assertEqual(self.bundle.lstat().st_ino, before[0])
        if kind == 'empty': self.assertEqual(list(self.bundle.iterdir()), [])
        if kind == 'nonempty': self.assertEqual((self.bundle / 'keep').read_bytes(), b'keep')
        if kind == 'file': self.assertEqual(self.bundle.read_bytes(), b'keep')
        if kind == 'symlink': self.assertTrue(self.bundle.is_symlink())
        self.assertEqual(list(self.root.glob('.bundle.staging-*')), [])

    def test_unsupported_platform_fails_closed(self):
        with patch.object(sealer.sys, 'platform', 'unsupported'), patch.object(sealer.os, 'rename') as fallback:
            with self.assertRaises(SealError): self.seal()
            fallback.assert_not_called()
        self.assertFalse(self.bundle.exists())
        self.assertEqual(list(self.root.glob('.bundle.staging-*')), [])

    def test_missing_native_primitive_fails_closed(self):
        with patch.object(sealer.sys, 'platform', 'linux'), patch.object(sealer.ctypes, 'CDLL', return_value=object()), patch.object(sealer.os, 'rename') as fallback:
            with self.assertRaises(SealError): self.seal()
            fallback.assert_not_called()
        self.assertFalse(self.bundle.exists())

    def test_native_unsupported_filesystem_fails_closed(self):
        class Reject:
            def __call__(self, *args):
                ctypes.set_errno(errno.EINVAL)
                return -1
        class Lib:
            renameat2 = Reject()
        with patch.object(sealer.sys, 'platform', 'linux'), patch.object(sealer.ctypes, 'CDLL', return_value=Lib()), patch.object(sealer.os, 'rename') as fallback:
            with self.assertRaises(SealError): self.seal()
            fallback.assert_not_called()
        self.assertFalse(self.bundle.exists())

    def test_native_other_platform_dispatch_simulated(self):
        calls = []
        class Fn:
            def __call__(self, *args):
                calls.append(args)
                return 0
        class Lib:
            renamex_np = Fn()
        with patch.object(sealer.sys, 'platform', 'darwin'), patch.object(sealer.ctypes, 'CDLL', return_value=Lib()):
            sealer._promote_noreplace(self.src, self.bundle)
        self.assertEqual(calls, [(os.fsencode(self.src), os.fsencode(self.bundle), 4)])
        with patch.object(sealer.sys, 'platform', 'win32'), patch.object(sealer.os, 'rename') as rename:
            sealer._promote_noreplace(self.src, self.bundle)
            rename.assert_called_once_with(self.src, self.bundle)

    def test_walk_error_fails_closed(self):
        self.seal()
        def bad_walk(*args, **kwargs):
            kwargs['onerror'](PermissionError('synthetic inaccessible subtree'))
            return []
        with patch('horizm.canonical.os.walk', side_effect=bad_walk):
            self.assertFalse(verify_bundle(self.bundle).ok)
            with self.assertRaises(SealError): seal_bundle(self.src, self.root / 'new')

    def test_read_error_is_controlled(self):
        self.seal()
        with patch('horizm.verifier.read_regular_bytes', side_effect=PermissionError('synthetic read failure')):
            self.assertFalse(verify_bundle(self.bundle).ok)
        with patch('horizm.verifier.sha256_file', side_effect=PermissionError('synthetic read failure')):
            self.assertFalse(verify_bundle(self.bundle).ok)
        with patch('horizm.sealer.shutil.copyfile', side_effect=PermissionError('synthetic copy failure')):
            with self.assertRaises(SealError): seal_bundle(self.src, self.root / 'new')

    @unittest.skipUnless(hasattr(os, 'mkfifo'), 'POSIX FIFO required')
    def test_fifo_refused_before_read(self):
        self.seal()
        (self.bundle / 'data.txt').unlink()
        os.mkfifo(self.bundle / 'data.txt')
        with patch('horizm.verifier.sha256_file') as hash_file:
            self.assertFalse(verify_bundle(self.bundle).ok)
            hash_file.assert_not_called()
        os.mkfifo(self.src / 'fifo')
        with self.assertRaises(SealError): seal_bundle(self.src, self.root / 'new')

    @unittest.skipUnless(hasattr(os, 'mkfifo'), 'POSIX FIFO required')
    def test_fifo_manifest_refused_before_read(self):
        self.seal()
        (self.bundle / 'manifest.json').unlink()
        os.mkfifo(self.bundle / 'manifest.json')
        with patch('horizm.verifier.read_regular_bytes') as read:
            self.assertFalse(verify_bundle(self.bundle).ok)
            read.assert_not_called()

    def test_reserved_root_case_and_directory(self):
        for name, directory in [('MANIFEST.JSON', False), ('receipt.json', True)]:
            with self.subTest(name=name):
                path = self.src / name
                if directory: path.mkdir()
                else: path.write_bytes(b'x')
                with self.assertRaises(SealError): self.seal()
                if directory: path.rmdir()
                else: path.unlink()
        self.seal()
        # A directory at a reserved name is invalid regardless of filesystem case folding.
        (self.bundle / 'manifest.json').unlink()
        (self.bundle / 'MANIFEST.JSON').mkdir()
        self.assertFalse(verify_bundle(self.bundle).ok)

    def test_directory_case_collision(self):
        (self.src / 'A').mkdir()
        if (self.src / 'a').exists(): self.skipTest('Case-insensitive filesystem')
        (self.src / 'a').mkdir()
        (self.src / 'A' / 'one').write_bytes(b'x')
        (self.src / 'a' / 'two').write_bytes(b'y')
        with self.assertRaises(SealError): self.seal()
        (self.src / 'a' / 'two').unlink()
        (self.src / 'a').rmdir()
        self.seal()
        (self.bundle / 'a').mkdir()
        self.assertFalse(verify_bundle(self.bundle).ok)

    def test_manifest_directory_collision(self):
        self.seal()
        m = json.loads((self.bundle / 'manifest.json').read_bytes())
        for rels in [('A/one', 'a/two'), ('A', 'a/two')]:
            m['files'] = [{'path': rel, 'sha256': sha256_bytes(b'x'), 'size': 1} for rel in rels]
            self.rewrite(manifest=m, receipt_update={'file_count': 2, 'total_bytes': 2})
            self.assertTrue(any('collision' in e for e in verify_bundle(self.bundle).errors))

    def test_nonportable_windows_paths(self):
        for path in ('NUL', 'con.txt', 'dir/COM1.csv', 'LPT².txt', 'a.', 'a ', 'a?b', 'a*b', 'CONIN$'):
            with self.subTest(path=path), self.assertRaises(CanonicalError): validate_relpath(path)

    def test_empty_directories_not_sealed(self):
        (self.src / 'empty').mkdir()
        self.seal()
        self.assertFalse((self.bundle / 'empty').exists())
        (self.bundle / 'empty').mkdir()
        self.assertTrue(verify_bundle(self.bundle).ok)


if __name__ == '__main__':
    unittest.main()
