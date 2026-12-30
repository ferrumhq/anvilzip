<p align="center">
  <img src=".github/readme/hero.png" width="100%" alt="AnvilZip, the archive manager that doesn't trust your archives. The main window shows the contents of a ZIP file.">
</p>

<p align="center">
  <a href="https://github.com/ferrumhq/anvilzip/releases"><img alt="Release" src="https://img.shields.io/github/v/release/ferrumhq/anvilzip?include_prereleases&style=flat-square&color=ff6a00"></a>
  <a href="https://github.com/ferrumhq/anvilzip/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/ferrumhq/anvilzip/ci.yml?branch=main&style=flat-square&label=CI"></a>
  <img alt="Platforms: Windows and Linux" src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux-2b2f36?style=flat-square">
  <img alt="Written in Rust" src="https://img.shields.io/badge/built%20with-Rust-2b2f36?style=flat-square&logo=rust">
  <a href="#license"><img alt="License: MIT or Apache-2.0" src="https://img.shields.io/badge/license-MIT%20%7C%20Apache--2.0-2b2f36?style=flat-square"></a>
</p>

<p align="center">
  <a href="https://github.com/ferrumhq/anvilzip/releases/latest/download/AnvilZip-Setup-x64.exe"><img height="42" alt="Download the Windows installer" src="https://img.shields.io/badge/Windows-Download%20installer-ff6a00?style=for-the-badge&logo=data:image/svg%2bxml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCIgZmlsbD0iI2ZmZiI%2BPHBhdGggZD0iTTIgMmg5LjV2OS41SDJ6TTEyLjUgMkgyMnY5LjVoLTkuNXpNMiAxMi41aDkuNVYyMkgyek0xMi41IDEyLjVIMjJWMjJoLTkuNXoiLz48L3N2Zz4%3D&labelColor=1c1f26"></a>
  &nbsp;
  <a href="https://github.com/ferrumhq/anvilzip/releases/latest/download/AnvilZip-Portable-x64.exe"><img height="42" alt="Download the portable Windows build" src="https://img.shields.io/badge/Windows-Portable-3a404c?style=for-the-badge&logo=data:image/svg%2bxml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCIgZmlsbD0iI2ZmZiI%2BPHBhdGggZD0iTTIgMmg5LjV2OS41SDJ6TTEyLjUgMkgyMnY5LjVoLTkuNXpNMiAxMi41aDkuNVYyMkgyek0xMi41IDEyLjVIMjJWMjJoLTkuNXoiLz48L3N2Zz4%3D&labelColor=1c1f26"></a>
  &nbsp;
  <a href="#install"><img height="42" alt="Install on Linux" src="https://img.shields.io/badge/Linux-deb%20%C2%B7%20rpm%20%C2%B7%20Arch%20%C2%B7%20AppImage-3a404c?style=for-the-badge&logo=linux&logoColor=white&labelColor=1c1f26"></a>
</p>

<p align="center">
  <a href="#why-anvilzip">Why</a> ·
  <a href="#install">Install</a> ·
  <a href="#formats">Formats</a> ·
  <a href="#command-line">Command line</a> ·
  <a href="SECURITY.md">Security</a>
</p>

## Why AnvilZip

An archive from the internet is input chosen by a stranger. AnvilZip opens it in a locked room.

<table>
  <tr>
    <td width="33%" valign="top"><h3>🧱 Sandboxed</h3>Archives are read and unpacked by a separate process with no network access.</td>
    <td width="33%" valign="top"><h3>🚧 No escapes</h3><code>..</code> paths, links, device names and disguised extensions are blocked.</td>
    <td width="33%" valign="top"><h3>💣 Bomb-proof limits</h3>Real bytes are counted, whatever the archive header claims.</td>
  </tr>
  <tr>
    <td valign="top"><h3>🌐 Download mark kept</h3>On Windows, extracted files stay marked as coming from the internet.</td>
    <td valign="top"><h3>🔐 Passwords</h3>AES-256 for ZIP and 7z, <a href="https://age-encryption.org">age</a> encryption for tar archives.</td>
    <td valign="top"><h3>🙅 No tracking</h3>No telemetry and no ads. The update check on Windows can be turned off.</td>
  </tr>
</table>

<p align="center">
  <img src=".github/readme/how-it-works.png" width="100%" alt="An archive is read and unpacked by a worker inside an operating system sandbox with no network. Only files that pass the path, link and size checks reach your folder.">
</p>

It is not an antivirus, and it does not sandbox the programs you open extracted files with. [The full threat model](SECURITY.md).

## Screenshots

<p align="center">
  <img src=".github/readme/add.png" width="49%" alt="The Add to archive window: format, compression level and password">
  <img src=".github/readme/extract.png" width="49%" alt="The Extract window: destination folder and what to do with existing files">
</p>

## Install

**Windows 10 / 11** (x64), in PowerShell:

```powershell
irm https://ferrumhq.github.io/anvilzip/install.ps1 | iex
```

**Linux** (x86_64, glibc 2.35+) with apt, dnf or pacman:

```sh
curl -fsSL https://ferrumhq.github.io/anvilzip/install.sh | sh
```

Both scripts verify what they download. Every file is also on the [releases page](https://github.com/ferrumhq/anvilzip/releases).

> [!NOTE]
> AnvilZip is in beta. The binaries are not code-signed, so Windows shows a SmartScreen warning. Compare downloads with `SHA256SUMS.txt`.

<details>
<summary><b>Debian, Ubuntu, Mint: add the repository by hand</b></summary>

Signing key fingerprint: `F9F810C9FAEE6F699FF8FD9DE9DA7EE3A07072D2`

```sh
sudo install -d /etc/apt/keyrings
curl -fsSL https://ferrumhq.github.io/anvilzip/anvilzip.asc | sudo tee /etc/apt/keyrings/anvilzip.asc > /dev/null
echo "deb [signed-by=/etc/apt/keyrings/anvilzip.asc] https://ferrumhq.github.io/anvilzip/apt stable main" | sudo tee /etc/apt/sources.list.d/anvilzip.list
sudo apt update
sudo apt install anvilzip
```

</details>

<details>
<summary><b>Fedora: add the repository by hand</b></summary>

```sh
sudo curl -fsSL https://ferrumhq.github.io/anvilzip/anvilzip.repo -o /etc/yum.repos.d/anvilzip.repo
sudo dnf install anvilzip
```

</details>

<details>
<summary><b>Arch and derivatives: add the repository by hand</b></summary>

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

</details>

<details>
<summary><b>Install from a downloaded file</b></summary>

| System | File | How |
| --- | --- | --- |
| Windows | `AnvilZip-Setup-x64.exe` | Run it. No administrator rights needed. |
| Windows | `AnvilZip-Portable-x64.exe` | Run it from anywhere. |
| Debian, Ubuntu, Mint | `anvilzip_<version>_amd64.deb` | `sudo apt install ./<file>` |
| Fedora | `anvilzip-<version>-1.x86_64.rpm` | `sudo dnf install ./<file>` |
| Arch | `anvilzip-<version>-1-x86_64.pkg.tar.zst` | `sudo pacman -U <file>` |
| Any Linux | `AnvilZip-<version>-x86_64.AppImage` | Make it executable and run it. |
| Any Linux | `anvilzip-<version>-linux-x64.tar.zst` | Unpack and run `anvilzip`. |

</details>

On Linux, AnvilZip joins the menus of Dolphin, Nemo, GNOME Files (needs the Python extension for Nautilus) and Thunar's archive plugin.

## Formats

| Format | Open | Create | Password |
| --- | :---: | :---: | :---: |
| ZIP | ✅ | ✅ | ✅ |
| 7z | ✅ | ✅ | ✅ |
| tar, tar.zst, tar.gz, tar.xz, tar.bz2 | ✅ | ✅ | ✅ |
| gz, bz2, xz, zst (single file) | ✅ | | |
| RAR | ✅ | | |
| CAB, ISO | ✅ | | |
| jar, apk, whl, docx, epub, cbz and other ZIP-based files | ✅ | | |
| Self-extracting archives, contents of `.exe` and `.dll` | ✅ | | |

<details>
<summary><b>Limits and password details</b></summary>

- The format is detected from the content, not only from the extension.
- CAB: no Quantum compression or multi-cabinet sets. ISO: ISO 9660 and Joliet, not UDF.
- ZIP file names stay readable; 7z and tar archives hide them.
- Windows Explorer cannot open AES-encrypted ZIP files. ZipCrypto is available for that case, and it is weak.
- Encrypted tar archives are saved as `*.tar.*.age` and also open with `age` or `rage`.
- Password-protected ZIP and tar archives cannot be edited yet.

</details>

## Command line

```sh
anvilzip-cli add backup.7z photos notes.txt -e    # create, asking for a password
anvilzip-cli list backup.7z                       # show what is inside
anvilzip-cli test backup.7z                       # check every file
anvilzip-cli extract backup.7z -o restored        # unpack into a folder
```

On Linux `anvilzip` takes the same commands. Run `anvilzip-cli --help` for all options.

## Build from source

<details>
<summary><b>Rust 1.95 or newer</b></summary>

On Windows install the MSVC Build Tools with the Windows SDK. On Debian or Ubuntu:

```sh
sudo apt install build-essential pkg-config libxkbcommon-dev libwayland-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev
```

```sh
git clone https://github.com/ferrumhq/anvilzip.git
cd anvilzip
cargo build --locked --release -p anvilzip-gui -p anvilzip-cli --features rar
cargo test --workspace
```

The programs are in `target/release`. Leave out `--features rar` to build without the RAR reader.

</details>

## Feedback

[Report a bug or suggest a feature](https://github.com/ferrumhq/anvilzip/issues/new/choose) · [Report a vulnerability privately](https://github.com/ferrumhq/anvilzip/security/advisories/new) · [Privacy](PRIVACY.md)

Pull requests are closed.

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option. Released builds read RAR with `unrar-rs`, which is bound by the [UnRAR license](packaging/windows/license-unrar.txt).
