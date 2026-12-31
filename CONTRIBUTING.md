# Contributing

Thanks for helping test and improve Sentinel.

## Scope & safety rules
- Keep Microsoft Defender enabled while testing.
- Normal PRs and beta releases cover **user-mode code only** (`crates/`).
- Do not include driver installation scripts, test-signing commands for end users, or third-party YARA rule bundles.
- Changes under `driver/` or `amsi/` stay strictly unintegrated research skeletons until reviewed by experienced Windows driver developers.

## Before opening a PR
Run on a clean checkout:

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --workspace --release
```

Do not upload malware samples, private files, credentials, or sensitive paths to Issues or PRs.
