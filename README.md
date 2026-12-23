# FastZip

FastZip is an open-source, security-first archiver written in Rust, focused on fast, standards-compatible `.zip`, `.7z`, and seekable `.tar.zst` archives.

> **Status:** Early active development. Core crates are being built incrementally in modular PRs.

## Architecture Principles

- **Memory-safe core:** Container parsing, validation, and policy crates enforce `#![forbid(unsafe_code)]` and zero panics in library code.
- **Defense-in-depth security:** Deterministic path validation (`SafeRelativePath`), symlink/hardlink escape prevention, streaming decompression quotas, Windows Mark-of-the-Web (`Zone.Identifier`) propagation, and OS-level process sandboxing for untrusted archive workers.
- **Standards compatibility first:**
  - `.zip` defaults to `Store` + `Deflate` for full compatibility with Windows Explorer (`zipfldr.dll`).
  - `.7z` uses chunked solid blocks with automatic `Copy`/`Store` routing for incompressible data.
  - `.tar.zst` uses single-pass seekable Zstandard frames (RFC 8878) that remain readable by standard `tar --zstd`.

## Workspace Layout

- `crates/fastzip-types` — Shared error types, archive metadata types, and `SafeRelativePath` validation.
- `crates/fastzip-guard` — Extraction security guards: symlink/hardlink blocking, root-escape checks, streaming zip-bomb quotas, and Windows Mark-of-the-Web (`Zone.Identifier`) propagation.
- `crates/fastzip-entropy` — Fast 16 KiB magic-byte and Shannon entropy classifier for adaptive `Store` vs `Compress` routing.
- `crates/fastzip-formats` — Archive format engines (`.zip` with `Store` + `zlib-rs` SIMD `Deflate` default and opt-in `Zstd`, and single-pass seekable `.tar.zst` with RFC 8878 skippable TOC) integrated with `fastzip-guard` and `fastzip-entropy`.

## Development Checks

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.
