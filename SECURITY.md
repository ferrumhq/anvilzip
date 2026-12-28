# Security Policy

## Threat Model

AnvilZip treats every input archive as untrusted by default. Security is enforced through
defense-in-depth layers:

1. **Memory-safe container parsing and UI (`#![forbid(unsafe_code)]`)** across `anvilzip-types`,
   `anvilzip-guard`, `anvilzip-entropy`, `anvilzip-formats`, `anvilzip-cli`, and `anvilzip-gui`.
   No untrusted media/document container parsers or untrusted raster/SVG decoders run in the
   host GUI process.
   Viewer previews of raster images (PNG, JPEG, GIF, WebP, BMP, ICO) are decoded by the sandboxed
   worker, which returns size-bounded RGBA pixels.
   Archive comments are read by the worker, size-limited, and displayed as plain text with control
   and bidirectional formatting characters removed.
2. **Deterministic path and extraction guards (`anvilzip-guard`)** against directory traversal,
   symlink/hardlink escapes, NTFS Alternate Data Streams, reserved Windows device names,
   Unicode extension spoofing, zip bombs, disk exhaustion, and Mark-of-the-Web (MoTW)
   propagation bypasses.
3. **OS process sandboxing (`anvilzip-sandbox`)** re-invoking the current `anvilzip` binary
   with `--internal-sandbox-worker` (never searching adjacent paths) so untrusted archive
   parsing and decompression run inside an isolated worker:
   - **Windows:** Zero-capability `AppContainer`, explicit handle allowlist, `JobObject` limits,
     staged commits against reparse-point races, and `/DELAYLOAD` GUI/COM/WinRT DLLs so UI
     libraries are never loaded inside the worker.
   - **Linux:** `Landlock` filesystem confinement, `seccomp-bpf` syscall filtering,
     `PR_SET_NO_NEW_PRIVS`, and `RLIMIT_AS` bounds.
4. **Secret and temporary-file hygiene:** Archive passwords are held in `Zeroizing<String>`
   with `[REDACTED]` debug formatting and zeroized IPC buffers. Files extracted for external
   viewing are guarded by a detached `--internal-viewer-watch` helper that overwrites and
   deletes temporary files once the external viewer exits.
5. **Password-protected archives:** Decryption and parsing happen only inside the worker.

   | Format | Encryption |
   | --- | --- |
   | `.zip` | AES-256 (WinZip AE), or legacy ZipCrypto on request |
   | `.7z` | AES-256 |
   | `.tar`, `.tar.zst`, `.tar.gz`, `.tar.xz`, `.tar.bz2` | `age` v1 passphrase envelope (scrypt + ChaCha20-Poly1305), `*.tar.*.age` |

   For `.tar.*.age` the decrypted tar stream is never written to disk as an intermediate file.
   Every chunk is authenticated, a truncated file is refused before extraction starts, and a
   failed check leaves nothing in the destination folder. These files also open with `age` or
   `rage`. File names are hidden, the archive size is not. Each open spends about a second and
   256 MiB on key derivation, and files that require more than 512 MiB are refused.

## Security Boundaries

- Sandboxing confines archive parsing and decompression, not third-party applications chosen
  by the user to open an extracted file.
- Legacy ZipCrypto (opt-in when creating a `.zip`) is breakable and does not protect secrets.
  Both ZIP ciphers leave file names and sizes readable.
- Protecting against compromised host OS kernels, privileged local attackers, or physical
  memory inspection is outside the threat model.

## Supported Versions

Security fixes are applied to the latest release on the `main` branch.

## Reporting a Vulnerability

Please do **not** report security vulnerabilities through public GitHub issues.

Use GitHub's **Private Vulnerability Reporting** ("Report a vulnerability" in the repository's
Security tab) to submit a confidential report. Include:

- A description of the vulnerability and affected component.
- Minimal reproduction steps or a proof-of-concept archive/test case.
- The platform and AnvilZip version tested.

We aim to acknowledge reports within 48 hours and coordinate a fix before public disclosure.
