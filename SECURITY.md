# Security Policy

## Threat Model

AnvilZip treats every input archive as untrusted by default. Security is enforced through
defense-in-depth layers:

1. **Memory-safe container parsing and validation** (`#![forbid(unsafe_code)]` across core
   crates).
2. **Deterministic path and extraction guards (`anvilzip-guard`)** against directory traversal,
   symlink/hardlink escapes, NTFS Alternate Data Streams, reserved Windows device names,
   Unicode extension spoofing, zip bombs, and Mark-of-the-Web (MoTW) propagation bypasses.
3. **OS process sandboxing (`anvilzip-sandbox`)** isolating untrusted archive parsing and
   decompression inside a restricted worker process.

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
