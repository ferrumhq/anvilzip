# Privacy Policy

AnvilZip will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it.

## Local-Only Operation

- **No telemetry or analytics:** AnvilZip contains no telemetry, crash reporting, usage tracking, advertising, or background update checks.
- **No network access during archive processing:** Archive inspection and extraction run inside isolated OS-sandboxed worker processes (`AppContainer` with zero network capabilities on Windows; `Landlock` and `seccomp-bpf` blocking network socket creation on Linux).
- **Local configuration only:** User preferences (such as theme mode, archive defaults, and recent extraction folders) are stored exclusively on the local machine in the user's standard configuration directory (`gui.json`).
- **Explicit user navigation only:** The only external URL action in the installer or documentation (opening the project's GitHub repository page in the default browser) occurs strictly when the user explicitly clicks the corresponding `GitHub` link or button.
