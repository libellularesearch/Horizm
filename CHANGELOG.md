# Changelog

All notable changes to this project will be documented in this file.

## [0.1.0] - 2026-12-03

### Added
- Zero-dependency Python `stdlib` package for deterministic artifact sealing (`seal`), 100% static integrity verification (`verify`), and trusted QA execution (`run-qa`).
- Atomic exclusive bundle promotion without overwriting existing targets (`renameat2` on Linux, `renamex_np` on macOS, `os.rename` on Windows) with fail-closed platform checks.
- Strict canonical JSON (`UTF-8` without BOM, sorted keys, no duplicate keys, no `NaN`/`Infinity`/`1e400`, strict integer type checks).
- Post-QA integrity verification (including on non-zero exit and timeout) and optional external expected `SHA-256` verification.
- Complete reproducible scientific example (`examples/reproducible_experiment/`) using deterministic `Decimal` arithmetic (`65.2 kWh`).
- Full unit and adversarial regression test suite (43 tests) and multi-OS GitHub Actions CI.
