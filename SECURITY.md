# Security Policy

AnvilZip treats every archive as untrusted. If you find a way around that, we want to know.

<p align="center">
  <a href="https://github.com/ferrumhq/anvilzip/security/advisories/new"><img height="42" alt="Report a vulnerability privately" src="https://img.shields.io/badge/Report%20a%20vulnerability-private-ff6a00?style=for-the-badge&logo=github&labelColor=1c1f26"></a>
</p>

## Reporting a vulnerability

**Do not open a public issue.** Use the button above, or "Report a vulnerability" in the repository's Security tab. Include:

- what happens and which part of AnvilZip is affected;
- steps to reproduce, ideally with a proof-of-concept archive;
- your system and the AnvilZip version.

Please keep the details private until a fixed release is out.

## Supported versions

| Version | Security fixes |
| --- | :---: |
| Latest release | ✅ |
| Older releases | ❌ |

## What counts

| In scope | Out of scope |
| --- | --- |
| Escaping the sandbox, or network access from the worker | What another program does with a file you open from an archive |
| Writing outside the destination folder, or overwriting a file without permission | A compromised system, administrator access or memory inspection |
| Extracted files losing the Windows download mark | Malware that is extracted correctly: AnvilZip is not an antivirus |
| A crafted archive that gets past the size limits or crashes the app | The weakness of legacy ZipCrypto |
| An update that installs something unsigned or older | SmartScreen warnings: the binaries are not code-signed |
| Passwords or decrypted data left on disk | |

## How AnvilZip is hardened

<p align="center">
  <img src=".github/readme/how-it-works.png" width="100%" alt="An archive is read and unpacked by a worker inside an operating system sandbox with no network. Only files that pass the path, link and size checks reach your folder.">
</p>

| Layer | What it does |
| --- | --- |
| **Sandboxed worker** | AnvilZip starts its own executable again to parse and unpack; it never looks for another one next to it. **Windows:** `AppContainer` without capabilities, an explicit handle list, `JobObject` limits, no GUI libraries loaded. **Linux:** `Landlock`, `seccomp-bpf`, `PR_SET_NO_NEW_PRIVS`, `RLIMIT_AS`. |
| **Fail closed** | If the sandbox cannot start, the archive is not opened unless you allow a weaker mode in `Settings` > `Security`. |
| **Path guards** | Blocks traversal, symbolic and hard links, alternate data streams, reserved Windows names and disguised extensions. Extraction is staged, then moved into place. |
| **Resource limits** | Counts the bytes really written and stops on size, ratio, entry count or low disk space. |
| **Download mark** | On Windows, Mark-of-the-Web is copied to extracted files. |
| **Memory safety** | Every crate except `anvilzip-sandbox`, which calls the operating system, forbids `unsafe`. |
| **Previews** | The window does not parse media or document files. Images are decoded by the worker; archive comments are shown as plain text. |
| **Secrets** | Passwords are wiped from memory after use and hidden in debug output. Files opened from an archive are overwritten and deleted when the viewer closes. |
| **Updates** | Windows only. The manifest is signed (ed25519), only a newer version is accepted, and the installer runs only if its SHA-256 matches. |

## Password protection

| Format | Encryption | File names |
| --- | --- | --- |
| `.zip` | AES-256, or legacy ZipCrypto on request | Readable |
| `.7z` | AES-256 | Hidden |
| `.tar`, `.tar.zst`, `.tar.gz`, `.tar.xz`, `.tar.bz2` | [`age`](https://age-encryption.org) (scrypt + ChaCha20-Poly1305), `*.tar.*.age` | Hidden |

Decryption happens only inside the worker.

<details>
<summary><b>How encrypted tar archives behave</b></summary>

- The decrypted tar stream is never written to disk as an intermediate file.
- Every chunk is authenticated, a truncated file is refused before extraction starts, and a failed check leaves nothing in the destination folder.
- The files also open with `age` or `rage`. The size of the archive stays visible.
- Each open spends about a second and 256 MiB on key derivation. Files that need more than 512 MiB are refused.

</details>
