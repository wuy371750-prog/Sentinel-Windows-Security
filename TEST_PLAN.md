# Sentinel 0.5.0 verification plan

This plan validates the **user-mode prototype**. It does not certify antivirus effectiveness.

## 1. Reproducible build checks
Run from repository root:

```powershell
cargo fmt --all -- --check
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --workspace --release
```

Save command output and Rust toolchain versions with each test report.

## 2. Harmless functional tests
1. Scan a directory containing ordinary text files: no malware verdict expected.
2. Create a text file containing exactly `SENTINEL-HARMLESS-TEST-MARKER`; expect a
   match from `Sentinel_Test_Marker`. This validates rule plumbing only.
3. Scan a normal ZIP containing a harmless text file: expect bounded archive inspection.
4. Scan a ZIP with nested archives: verify the configured depth and total-byte budgets.
5. Scan an unreadable file or a path that does not exist: expect an error/incomplete result,
   never a clean bill of health.
6. Quarantine a disposable harmless test file, list it, restore it to an empty destination,
   then compare SHA-256 before and after. Never test on system files.

7. `learn` a disposable text file, append a few bytes to a copy, scan it: expect a variant warning.
8. Run `watch` on a test folder, drop the marker file in: expect one alert within about 6 seconds.

## 3. Safety and resilience checks
- Keep Microsoft Defender enabled throughout.
- Confirm the CLI reports non-zero exit status for hits and incomplete scans.
- Confirm oversized files and symlinks are reported as skipped.
- Confirm malformed YARA rules do not silently produce a claim of full coverage.
- Confirm a failed/partial scan is not described as clean.
- Do not run driver installation, test-signing, PPL, ELAM, or AMSI registration tests
  on a daily-use Windows installation.

## 4. Required report fields
- Sentinel commit / archive SHA-256
- Windows edition and build
- `rustc --version` and `cargo --version`
- Exact command and exit code
- Expected result / actual result
- Sanitized log excerpt
