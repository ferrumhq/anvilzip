# Privacy Policy

AnvilZip will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it.

## Local-Only Operation

- **No telemetry or analytics:** AnvilZip contains no telemetry, crash reporting, usage tracking, advertising, or background update checks.
- **No network access during archive processing:** Archive inspection and extraction run inside isolated OS-sandboxed worker processes (`AppContainer` with zero network capabilities on Windows; `Landlock` and `seccomp-bpf` blocking network socket creation on Linux).
- **Local configuration only:** User preferences (such as theme mode, archive defaults, and the default extraction folder) are stored exclusively on the local machine in the user's standard configuration directory (`gui.json`).
- **Explicit user navigation only:** The Windows installer has two external links on its last page: `Donate` (`https://spolzer.com/donate`) and `Source code` (`https://github.com/ferrumhq/anvilzip`). Each opens in your default browser only when you press its button.
