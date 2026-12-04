# Horizm

**A lightweight, zero-runtime-dependency Python toolkit for sealing research artifacts, verifying bundle integrity, and running trusted QA scripts.**

[Guía en español](README.es.md) · [Security and trust model](SECURITY.md) · [Methodology](METHODOLOGY.md)

## What it does

- `seal`: copies a stable source tree to a sibling staging directory and promotes it with a native atomic no-replace operation (Windows `os.rename`, Linux `renameat2(RENAME_NOREPLACE)`, macOS `renamex_np(RENAME_EXCL)`). Fails closed when unavailable or rejected by the filesystem; never falls back to check-then-rename.
- `verify`: static consistency checks (no code execution), including canonical JSON bytes, file sets, sizes, SHA-256 digests, portable paths, and declared QA identity. Optional external expected manifest digest pins the intended version.
- `run-qa`: explicit execution of trusted code with the caller's permissions, preceded by bundle and script hash checks and followed by verification against the original manifest digest. A nonzero exit, timeout, or post-check failure yields FAIL (or TIMEOUT).

**Not a sandbox.** Python `-B -I` restricts bytecode generation and interpreter configuration, not filesystem, network, process, or resource access. The post-check detects surviving changes within the verified scope, not all side effects; it does not roll them back. A matching hash is not proof of authorship, a scientific result, or provenance. See [SECURITY.md](SECURITY.md).

## Install from a local checkout

Python 3.10+; no third-party runtime dependencies. Building/installing from source requires setuptools >=68 and a compatible build environment.

```bash
python -m venv .venv
# Activate .venv using your platform's shell before running:
python -m pip install .
```

## Reproduce the example

The synthetic solar example has a fixed contract, input CSV, deterministic calculation, frozen output, and QA. From the repository root:

```bash
python examples/reproducible_experiment/calculate.py
horizm seal examples/reproducible_experiment out/exp_v1 --qa-script qa_verify.py --meta '{"experiment":"solar_irradiance_baseline","split":"synthetic"}'
horizm verify out/exp_v1
# Only after inspecting/trusting the script and its inputs:
horizm run-qa out/exp_v1 --timeout 15
```

The printed calculation should equal `examples/reproducible_experiment/result.json`. To check independent identity, obtain the exact digest printed by `seal` through a trusted independent channel (not the bundle itself), then substitute it for `EXPECTED_DIGEST` below:

```bash
horizm verify out/exp_v1 --expected-manifest-sha256 EXPECTED_DIGEST
```

The digest must be 64 lowercase hexadecimal characters. The API also accepts `verify_bundle(path, expected_manifest_sha256=digest)`. `--meta` accepts ordinary strict JSON object syntax, then serializes it canonically. Manifest and receipt must already match the Horizm canonical byte representation (sorted keys, compact UTF-8, no BOM, one trailing LF, finite Python JSON numbers; **not RFC 8785**). Schema v1 fields have strict types. Directories are not hashed; empty directories are not copied and their later presence is not an integrity failure, but unsafe directory paths and walk errors are rejected.

## Test and build

```bash
python -B -m unittest discover -s tests -v
python -m pip wheel --no-deps . -w dist
```

CI is configured for Linux, Windows and macOS on Python 3.10–3.12. Platform-specific tests can skip where the required filesystem feature is unavailable. Configuration is not evidence of a successful CI run.

## Scope

Version 0.1.0. Planned v0.2/v0.3 modules remain roadmap items, not implemented here. See [METHODOLOGY.md](METHODOLOGY.md) and [CONTRIBUTING.md](CONTRIBUTING.md).

MIT license. Cite the software using [CITATION.cff](CITATION.cff).
