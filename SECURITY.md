# Security and trust model

## Scope

Horizm 0.1.0 checks the identity and consistency of regular-file contents in a stable directory tree. The manifest and receipt use Horizm's own canonical UTF-8 JSON, not RFC 8785. `verify` performs static inspection only. A coherent rewrite of files, manifest and receipt can pass ordinary verification. Use `--expected-manifest-sha256` with a digest obtained independently from a trusted source to pin a version. SHA-256 alone does not establish authorship, timestamps, provenance or scientific validity.

## Trusted QA only

Invoking `run-qa` or `run_verified_qa` is explicit permission to execute the declared script. Inspect and trust all code and inputs first. `-B -I` is not a sandbox. The script runs with the user's permissions, inherits the process environment, may access external files/network, spawn processes and modify its own bundle. The output summary limit is not a memory/resource limit: output is captured before truncation. Timeout applies to the direct subprocess, not an entire process tree. Use an independently managed OS sandbox or disposable VM for untrusted code; Horizm provides neither.

Pre-verification and a script hash check precede execution; post-verification pins the original manifest digest after normal exit, nonzero exit, timeout or launch failure. Persistent changes in the verified scope cause failure. This is detection, not prevention or rollback; transient changes, external writes, restored bytes and background activity after the check can go undetected. A QA PASS does not certify scientific correctness.

## Filesystem assumptions

Keep source, bundle, staging parent and ancestors stable and under trusted control during operations. Static lstat/regular-file checks and walk errors fail closed; they do not establish a race-free snapshot under a hostile concurrent writer. Symlinks and reparse points inside inspected trees are forbidden. Regular-file bytes (not directory inventory, timestamps, modes, ACLs or hardlink identity) define the sealed content. Empty directories are excluded, but unsafe names and enumeration errors are rejected. Path checks catch common Windows-reserved names and casefold collisions; they are not a universal filesystem name equivalence model.

Promotion requires the platform-native atomic no-replace primitive on the actual filesystem: Windows os.rename, Linux renameat2 with RENAME_NOREPLACE, macOS renamex_np with RENAME_EXCL. No fallback to replacement rename. This does not promise crash durability/fsync, source immutability, or protection if a third party changes the staging directory or parent. Use a controlled location and sufficient space.

## Reporting vulnerabilities

When a repository is published, prefer its private vulnerability reporting channel if enabled, or contact its maintainers privately. Do not post secrets, private research data or exploit payloads publicly. Include version, platform/filesystem, minimal synthetic reproduction and observed/expected behavior. No external reporting channel has been configured by this corrective round.
