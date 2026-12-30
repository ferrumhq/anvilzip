# AnvilZip

AnvilZip is an open-source, security-first archive manager written in Rust for Windows and Linux, supporting standards-compatible `.zip`, `.7z`, seekable `.tar.zst`, `.tar`, `.tar.gz`/`.tar.xz`/`.tar.bz2`, single-file `.gz`/`.bz2`/`.xz`/`.zst` streams, read-only `.cab` and `.iso`, opt-in read-only `.rar`, and sandboxed content auto-detection for ZIP-based packages, SFX executables, and PE images.

## Install

Windows 10 and 11 (x64), in PowerShell:

```powershell
irm https://ferrumhq.github.io/anvilzip/install.ps1 | iex
```

Linux (x86_64, glibc 2.35 or newer), with apt, dnf or pacman:

```sh
curl -fsSL https://ferrumhq.github.io/anvilzip/install.sh | sh
```

On Windows the script downloads the release installer, checks its SHA-256 and installs AnvilZip for your account; on Linux it checks the signing key, adds the signed package repository and installs the package.

### Manual installation

Every file is on the [releases page](https://github.com/ferrumhq/anvilzip/releases).

**Windows:** run `AnvilZip-Setup-x64.exe` (per-format archive associations, a cascading Explorer `AnvilZip` context menu on all files and folders, and optional `PATH` registration for `anvilzip` and `anvilzip-cli`), or the portable `AnvilZip-Portable-x64.exe`.

**Linux, from the package repository** (signing key fingerprint `F9F810C9FAEE6F699FF8FD9DE9DA7EE3A07072D2`):

Debian, Ubuntu, Mint:

```sh
sudo install -d /etc/apt/keyrings
curl -fsSL https://ferrumhq.github.io/anvilzip/anvilzip.asc | sudo tee /etc/apt/keyrings/anvilzip.asc > /dev/null
echo "deb [signed-by=/etc/apt/keyrings/anvilzip.asc] https://ferrumhq.github.io/anvilzip/apt stable main" | sudo tee /etc/apt/sources.list.d/anvilzip.list
sudo apt update
sudo apt install anvilzip
```

Fedora:

```sh
sudo curl -fsSL https://ferrumhq.github.io/anvilzip/anvilzip.repo -o /etc/yum.repos.d/anvilzip.repo
sudo dnf install anvilzip
```

Arch and derivatives:

```sh
curl -fsSL https://ferrumhq.github.io/anvilzip/anvilzip.asc | sudo pacman-key --add -
sudo pacman-key --lsign-key F9F810C9FAEE6F699FF8FD9DE9DA7EE3A07072D2
printf '\n[anvilzip]\nSigLevel = Required\nServer = https://ferrumhq.github.io/anvilzip/arch/$arch\n' | sudo tee -a /etc/pacman.conf
conf=$(mktemp)
printf '[options]\nArchitecture = auto\n[anvilzip]\nSigLevel = Required\nServer = https://ferrumhq.github.io/anvilzip/arch/$arch\n' > "$conf"
sudo pacman --config "$conf" -Sy
rm "$conf"
sudo pacman -S --needed anvilzip
```

**Linux, from a release file:**

- Debian, Ubuntu, Mint: `sudo apt install ./anvilzip_<version>_amd64.deb`
- Fedora: `sudo dnf install ./anvilzip-<version>-1.x86_64.rpm`
- Arch and derivatives: `sudo pacman -U anvilzip-<version>-1-x86_64.pkg.tar.zst`
- Without installing: run `AnvilZip-<version>-x86_64.AppImage`, or unpack `anvilzip-<version>-linux-x64.tar.zst`.

## Status

AnvilZip is an early pre-release (beta): expect bugs and changes between versions. The binaries are not signed, so Windows shows a SmartScreen warning when you run them. Compare each download with `SHA256SUMS.txt` from the release page.

## Architecture Principles

- **Memory-safe core:** All parsing, validation, entropy, format, CLI, and GUI crates enforce `#![forbid(unsafe_code)]`, typed `Result<T, AnvilZipError>` returns, and zero panics in library code. `unsafe` is restricted strictly to OS sandboxing FFI calls inside `anvilzip-sandbox`.
- **Single-binary privilege separation:** Untrusted archives are never parsed or extracted in the host/UI process. `anvilzip` re-invokes its own executable (`std::env::current_exe()`) with `--internal-sandbox-worker` over length-prefixed JSON IPC:
  - **Windows:** `AppContainer` with zero capabilities, `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` limiting inherited handles to IPC pipes and a read-only archive `HANDLE`, `JobObject` memory/process limits, RAII-scoped ACL grants on the target staging directory, and MSVC `/DELAYLOAD` for GUI/COM/WinRT DLLs so sandboxed workers never load UI libraries.
  - **Linux:** `Landlock` filesystem restriction, `seccomp-bpf` syscall filtering (blocking network sockets, process creation and exec, signal syscalls aimed at other processes, x32 syscalls, and `io_uring`), `PR_SET_NO_NEW_PRIVS`, and `RLIMIT_AS` memory bounds.
- **Defense-in-depth extraction guards:**
  - Every archive entry path is validated through `SafeRelativePath` before touching the filesystem (rejecting absolute/UNC/drive paths, `..` traversal, Windows reserved device names, NTFS ADS streams, control characters, and Unicode bidi/padding spoofing).
  - Symlinks and hardlinks are blocked by default; staged extraction prevents partial writes from colliding with pre-existing files or reparse points.
  - Streaming decompression quotas (`QuotaReader` / `QuotaWriter`) count actual bytes written and abort zip-bombs (byte limits, entry count limits, disk-space reserve, and abnormal compression ratios) with automatic partial-file cleanup.
  - On Windows, Mark-of-the-Web (`Zone.Identifier`) is inherited onto extracted files (including nested archives); failing to apply MoTW to a dangerous extension aborts extraction and deletes the file.
  - Files opened externally from archives are staged in owner-only `SecureTemp` directories and tracked by a detached `--internal-viewer-watch` helper that overwrites (`zeroize`) and deletes the temporary file once the viewer exits, even after the GUI closes.
- **Standards compatibility and adaptive compression:**
  - **`.zip`:** Defaults to `Store` + parallel SIMD `Deflate` (`zlib-rs`) for full compatibility with Windows 11 Explorer (`zipfldr.dll`). Zstandard (ZIP method 93) is opt-in only.
  - **`.7z`:** Chunked solid `LZMA2` blocks (16 MiB default, grouped by extension) with `Copy`/`Store` routing for incompressible data and optional AES-256 encryption.
  - **`.tar.zst`:** Single-pass parallel framed Zstandard (4 MiB frames) with per-payload entropy classification, RFC 8878 skippable seek table, and trailing `AZTOC001` index for O(1) listing and targeted extraction while staying readable by standard `tar --zstd`.
  - **`.tar.gz` / `.tar.xz` / `.tar.bz2`:** Creation, streaming list, full and targeted extraction. These archives cannot be edited after creation.
  - **Passwords:** every format AnvilZip creates can be password-protected; see [Passwords](#passwords).
  - **Comments:** `.zip` comments are read and written, `.rar` comments are read. They are shown as plain text with control and bidirectional characters removed.
  - **`.cab` (read-only):** Stored, MSZIP and LZX folders, including self-extracting and IExpress executables. Quantum compression and multi-cabinet sets are not supported.
  - **`.iso` (read-only):** ISO 9660 with Joliet names. UDF images (including Windows installation media) and multi-extent files are rejected, and Rock Ridge extensions are ignored.
  - **`.rar` (opt-in read-only):** Disabled by default so the default build remains strictly `MIT OR Apache-2.0`. Enabling `--features rar` adds read-only `.rar` listing and sandboxed extraction via `unrar-rs` under UnRAR license terms (no RAR creation or compression).
  - **Content auto-detection, SFX, and PE inspection (read-only):** Inside the sandboxed worker, AnvilZip detects real container formats by magic bytes regardless of file extension — opening ZIP-based packages (`.jar`, `.apk`, `.whl`, `.nupkg`, `.vsix`, `.docx`/`.xlsx`/`.pptx`, `.epub`, `.cbz`), self-extracting `.exe` archives (ZIP/7z/RAR/CAB SFX), and raw PE32/PE32+ executables (`.exe`/`.dll` sections, `.rsrc` tree, certificates, and overlays) safely without running them.

## Passwords

| Format | Encryption | File names |
| --- | --- | --- |
| `.zip` | AES-256 (default), or legacy ZipCrypto on request | Readable |
| `.7z` | AES-256 | Hidden |
| `.tar`, `.tar.zst`, `.tar.gz`, `.tar.xz`, `.tar.bz2` | [`age`](https://age-encryption.org) v1 envelope (scrypt + ChaCha20-Poly1305), saved as `*.tar.*.age` | Hidden |

- Windows Explorer cannot open AES-encrypted `.zip` files. ZipCrypto is there only for that case and is weak.
- `*.tar.*.age` files also open with `age` or `rage`, for example `age -d -o backup.tar.gz backup.tar.gz.age`. The size of the archive stays visible.
- Each time such a file is listed, tested or extracted, deriving the key takes about a second and 256 MiB of memory. Files that need more than 512 MiB are refused.
- Only tar archives are opened from `.age` files, and password-protected `.zip` and tar archives cannot be edited yet.

## Usage

The Linux packages add AnvilZip to the menus of Dolphin, Nemo and GNOME Files, and to Thunar's archive plugin. GNOME Files needs `python3-nautilus` (Debian), `nautilus-python` (Fedora) or `python-nautilus` (Arch, install it yourself). Choose the file types AnvilZip opens in `Settings` > `Integration`; there the portable builds also add their menus.

### Single-Binary Entry Points (`anvilzip`)

- **GUI & shell integration:**
  - `anvilzip` — opens the desktop interface.
  - `anvilzip --open <path>` — opens an archive or directory in the GUI.
  - `anvilzip --extract-here <archive>` — extracts directly into the archive's folder.
  - `anvilzip --extract-to <archive>` — opens the extraction dialog for the archive.
  - `anvilzip --add <paths...>` — opens the create-archive dialog pre-populated with `<paths...>`.
- **Command line** (`anvilzip`, or the console binary `anvilzip-cli`):
  - `anvilzip add <archive> <inputs...>` (`a`) creates `.zip`, `.7z`, `.tar`, `.tar.zst`, `.tar.gz`, `.tar.xz` or `.tar.bz2`. An existing archive is replaced only with `-y`. A password-protected tar archive must be named `*.tar.*.age`.
  - `anvilzip extract <archive> [entry...] -o <dir>` (`x`) extracts everything or the listed entries; a folder includes its contents. `-y` overwrites existing files.
  - `anvilzip list <archive>` (`l`) shows the entries; `--json` prints them for scripts.
  - `anvilzip test <archive>` (`t`) checks that every entry can be extracted.

  `-p` takes a password, `-e` asks for it without showing it, and an encrypted archive is asked about when the command runs in a terminal. `-l` sets the level, `-t` the threads, `-q` silences output. Extraction limits and sandbox settings are under `Advanced` in `--help`. Exit codes: `0` success, `1` failure, `2` wrong arguments, `130` cancelled.

## Workspace Layout

| Crate | Role |
| --- | --- |
| `crates/anvilzip-types` | Shared error types (`AnvilZipError`), archive/entry metadata, and `SafeRelativePath` validation. |
| `crates/anvilzip-guard` | Extraction policy enforcement: symlink/hardlink blocking, root-containment checks, streaming zip-bomb quotas, and Windows Mark-of-the-Web (`Zone.Identifier`) propagation. |
| `crates/anvilzip-entropy` | 16 KiB magic-byte and Shannon entropy classifier for adaptive `Store` vs `Compress` routing. |
| `crates/anvilzip-formats` | Format engines for `.zip`, `.7z`, the tar family, single streams, read-only `.cab`, `.iso` and PE, and opt-in read-only `.rar` (`rar` feature), integrated with `anvilzip-guard` and `anvilzip-entropy`. |
| `crates/anvilzip-sandbox` | Broker/Worker OS sandbox runtime (`--internal-sandbox-worker`), Windows `AppContainer`/`JobObject` and Linux `Landlock`/`seccomp-bpf` isolation, staged commits, and zeroizing `SecureTemp`. |
| `crates/anvilzip-cli` | Shared CLI command library and headless `anvilzip-cli` binary (`add`, `extract`, `list`, `test`). |
| `crates/anvilzip-gui` | Unified `anvilzip` desktop application (`egui`/`eframe`) combining the GUI, shell-action flags, CLI dispatch, `--internal-sandbox-worker`, and `--internal-viewer-watch`. |

## Platform Support

- **Tier 1 (CI-verified):** Windows (`windows-latest`) and Linux (`ubuntu-latest`).

## Threat Model Boundaries

- OS sandboxing mitigates parser bugs and malicious archive content by confining the worker to the read-only archive handle and the per-operation staging directory with no network or subprocess access.
- On non-NTFS Windows volumes where `Zone.Identifier` ADS is unsupported, safe file types log a warning while dangerous executable/script extensions are blocked and removed.
- Extracting and opening a file in an external desktop application hands that file's contents to the external viewer; AnvilZip shreds temporary files after the viewer exits but does not sandbox third-party viewer applications.
- Protecting against compromised host OS kernels or physical memory inspection outside the process model is out of scope.

## Development Checks

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p anvilzip-formats -p anvilzip-sandbox -p anvilzip-cli -p anvilzip-gui --all-targets --features rar -- -D warnings
cargo test --workspace
cargo test -p anvilzip-formats -p anvilzip-sandbox -p anvilzip-cli -p anvilzip-gui --features rar
```

## Privacy

This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it. See [PRIVACY.md](PRIVACY.md) for details.

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.

When built with the optional `rar` Cargo feature (`--features rar`), read-only RAR decompression is subject to the UnRAR license restriction prohibiting use of UnRAR code to create RAR-compatible archivers or re-create the proprietary RAR compression algorithm. Default builds do not include `unrar-rs`.
