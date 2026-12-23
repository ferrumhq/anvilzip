# AnvilZip

AnvilZip is an open-source, security-first archiver written in Rust for Windows and Linux, focused on standards-compatible `.zip`, `.7z`, seekable `.tar.zst`, and `.tar.gz`/`.tar.xz` archives.

> **Status:** Active core development. Library crates and the OS-sandboxed worker runtime are built incrementally; CLI and GUI frontends are not yet published.

## Architecture Principles

- **Memory-safe core:** All parsing, validation, entropy, and format crates enforce `#![forbid(unsafe_code)]`, typed `Result<T, AnvilZipError>` returns, and zero panics in library code. `unsafe` is restricted strictly to OS sandboxing FFI calls inside `anvilzip-sandbox`.
- **Two-process privilege separation:** Untrusted archives are never parsed or extracted in the host process. `anvilzip-sandbox` spawns an isolated `anvilzip-worker` process per operation over length-prefixed JSON IPC:
  - **Windows:** `AppContainer` with zero capabilities, `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` limiting inherited handles to IPC pipes and a read-only archive `HANDLE`, `JobObject` memory/process limits, and RAII-scoped ACL grants on the target directory.
  - **Linux:** `Landlock` filesystem restriction, `seccomp-bpf` syscall filtering (blocking network sockets, child exec, and `io_uring`), `PR_SET_NO_NEW_PRIVS`, and `RLIMIT_AS` memory bounds.
- **Defense-in-depth extraction guards:**
  - Every archive entry path is validated through `SafeRelativePath` before touching the filesystem (rejecting absolute/UNC/drive paths, `..` traversal, Windows reserved device names, NTFS ADS streams, control characters, and Unicode bidi/padding spoofing).
  - Symlinks and hardlinks are blocked by default.
  - Streaming decompression quotas (`QuotaReader` / `QuotaWriter`) count actual bytes written and abort zip-bombs (byte limits, entry count limits, and abnormal compression ratios) with automatic partial-file cleanup.
  - On Windows, Mark-of-the-Web (`Zone.Identifier`) is inherited onto extracted files (including nested archives); failing to apply MoTW to a dangerous extension aborts extraction and deletes the file.
  - Temporary files opened for inspection (`SecureTemp`) use owner-only permissions, OS child-process tracking, and zeroization (`zeroize`) before deletion.
- **Standards compatibility and adaptive compression:**
  - **`.zip`:** Defaults to `Store` + parallel SIMD `Deflate` (`zlib-rs`) for full compatibility with Windows 11 Explorer (`zipfldr.dll`). Zstandard (ZIP method 93) is opt-in only.
  - **`.7z`:** Chunked solid `LZMA2` blocks (16 MiB default, grouped by extension) with `Copy`/`Store` routing for incompressible data and optional AES-256 encryption.
  - **`.tar.zst`:** Single-pass parallel framed Zstandard (4 MiB frames) with per-payload entropy classification, RFC 8878 skippable seek table, and trailing `AZTOC001` index for O(1) listing and single-file extraction while staying readable by standard `tar --zstd`.
  - **`.tar.gz` / `.tar.xz`:** Streaming list, full extraction, and single-file extraction guarded by `anvilzip-guard`.
  - **`.rar` (opt-in read-only):** Disabled by default so the default build remains strictly `MIT OR Apache-2.0`. Enabling the `rar` Cargo feature adds read-only `.rar` listing and sandboxed extraction via `unrar-rs` under UnRAR license terms (no RAR creation or compression).

## Workspace Layout

| Crate | Role |
| --- | --- |
| `crates/anvilzip-types` | Shared error types (`AnvilZipError`), archive/entry metadata, and `SafeRelativePath` validation. |
| `crates/anvilzip-guard` | Extraction policy enforcement: symlink/hardlink blocking, root-containment checks, streaming zip-bomb quotas, and Windows Mark-of-the-Web (`Zone.Identifier`) propagation. |
| `crates/anvilzip-entropy` | 16 KiB magic-byte and Shannon entropy classifier for adaptive `Store` vs `Compress` routing. |
| `crates/anvilzip-formats` | Format engines for `.zip`, `.7z`, seekable `.tar.zst`, `.tar.gz`, `.tar.xz`, and opt-in read-only `.rar` (`rar` feature), integrated with `anvilzip-guard` and `anvilzip-entropy`. |
| `crates/anvilzip-sandbox` | Broker/Worker OS sandbox runtime (`anvilzip-worker` binary), Windows `AppContainer`/`JobObject` and Linux `Landlock`/`seccomp-bpf` isolation, and zeroizing `SecureTemp`. |

## Platform Support

- **Tier 1 (CI-verified):** Windows (`windows-latest`) and Linux (`ubuntu-latest`).

## Threat Model Boundaries

- OS sandboxing mitigates parser bugs and malicious archive content by confining the worker to the read-only archive handle and the target extraction directory with no network or subprocess access.
- On non-NTFS Windows volumes where `Zone.Identifier` ADS is unsupported, safe file types log a warning while dangerous executable/script extensions are blocked and removed.
- Protecting against compromised host OS kernels or physical memory inspection outside the process model is out of scope.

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

When built with the optional `rar` Cargo feature (`--features rar` / `--all-features`), read-only RAR decompression is subject to the UnRAR license restriction prohibiting use of UnRAR code to create RAR-compatible archivers or re-create the proprietary RAR compression algorithm. Default builds do not include `unrar-rs`.
