#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 3 ]]; then
  echo "Usage: $0 <version> <target_release_dir> <out_dir>" >&2
  exit 1
fi

RAW_VERSION="$1"
VERSION="${RAW_VERSION#v}"
if [[ ! "${VERSION}" =~ ^[0-9][0-9A-Za-z.+~-]*$ ]]; then
  echo "Invalid package version: ${RAW_VERSION}" >&2
  exit 1
fi
RELEASE_DIR="$(cd "$2" && pwd)"
OUT_DIR="$3"
mkdir -p "${OUT_DIR}"
OUT_DIR="$(cd "${OUT_DIR}" && pwd)"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

GUI_BIN="${RELEASE_DIR}/anvilzip"
CLI_BIN="${RELEASE_DIR}/anvilzip-cli"
DESKTOP_FILE="${SCRIPT_DIR}/anvilzip.desktop"
ICON_FILE="${REPO_ROOT}/packaging/icons/anvilzip.png"
LICENSE_MIT="${REPO_ROOT}/LICENSE-MIT"
LICENSE_APACHE="${REPO_ROOT}/LICENSE-APACHE"

for required in "${GUI_BIN}" "${CLI_BIN}" "${DESKTOP_FILE}" "${ICON_FILE}" "${LICENSE_MIT}" "${LICENSE_APACHE}"; do
  if [[ ! -f "${required}" ]]; then
    echo "Missing required file: ${required}" >&2
    exit 1
  fi
done

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR}"' EXIT

# 1. Debian package (.deb)
DEB_ROOT="${WORK_DIR}/deb"
install -d "${DEB_ROOT}/DEBIAN" \
  "${DEB_ROOT}/usr/bin" \
  "${DEB_ROOT}/usr/share/applications" \
  "${DEB_ROOT}/usr/share/icons/hicolor/256x256/apps" \
  "${DEB_ROOT}/usr/share/doc/anvilzip"

install -m 0755 "${GUI_BIN}" "${DEB_ROOT}/usr/bin/anvilzip"
install -m 0755 "${CLI_BIN}" "${DEB_ROOT}/usr/bin/anvilzip-cli"
install -m 0644 "${DESKTOP_FILE}" "${DEB_ROOT}/usr/share/applications/anvilzip.desktop"
install -m 0644 "${ICON_FILE}" "${DEB_ROOT}/usr/share/icons/hicolor/256x256/apps/anvilzip.png"
install -m 0644 "${LICENSE_MIT}" "${DEB_ROOT}/usr/share/doc/anvilzip/LICENSE-MIT"
install -m 0644 "${LICENSE_APACHE}" "${DEB_ROOT}/usr/share/doc/anvilzip/LICENSE-APACHE"

INSTALLED_SIZE_KB="$(du -sk "${DEB_ROOT}/usr" | awk '{print $1}')"
# The newest glibc symbol the binaries use: apt then refuses an older system instead of
# installing programs that cannot start there.
GLIBC_MIN="$(objdump -T "${GUI_BIN}" "${CLI_BIN}" | grep -o 'GLIBC_[0-9][0-9.]*' | sort -uV | tail -n 1)"
GLIBC_MIN="${GLIBC_MIN#GLIBC_}"
cat > "${DEB_ROOT}/DEBIAN/control" <<EOF
Package: anvilzip
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: amd64
Installed-Size: ${INSTALLED_SIZE_KB}
Maintainer: FerrumHQ <noreply@github.com>
Depends: libc6 (>= ${GLIBC_MIN}), libgcc-s1, libxkbcommon0, libwayland-client0, libxcb1, libxcb-render0, libxcb-shape0, libxcb-xfixes0
Description: Security-first archive manager written in Rust
 Sandboxed archive manager supporting ZIP, 7Z, seekable TAR.ZST,
 TAR.GZ, TAR.XZ, and read-only RAR archives.
EOF

chmod 0644 "${DEB_ROOT}/DEBIAN/control"

DEB_OUT="${OUT_DIR}/anvilzip_${VERSION}_amd64.deb"
rm -f "${DEB_OUT}"
dpkg-deb --root-owner-group --build "${DEB_ROOT}" "${DEB_OUT}"

# 2. AppImage (when appimagetool is available)
if command -v appimagetool >/dev/null 2>&1; then
  APPDIR="${WORK_DIR}/AnvilZip.AppDir"
  install -d "${APPDIR}/usr/bin" \
    "${APPDIR}/usr/share/applications" \
    "${APPDIR}/usr/share/icons/hicolor/256x256/apps" \
    "${APPDIR}/usr/share/doc/anvilzip"

  install -m 0755 "${GUI_BIN}" "${APPDIR}/usr/bin/anvilzip"
  install -m 0755 "${CLI_BIN}" "${APPDIR}/usr/bin/anvilzip-cli"
  install -m 0644 "${DESKTOP_FILE}" "${APPDIR}/usr/share/applications/anvilzip.desktop"
  install -m 0644 "${ICON_FILE}" "${APPDIR}/usr/share/icons/hicolor/256x256/apps/anvilzip.png"
  install -m 0644 "${LICENSE_MIT}" "${APPDIR}/usr/share/doc/anvilzip/LICENSE-MIT"
  install -m 0644 "${LICENSE_APACHE}" "${APPDIR}/usr/share/doc/anvilzip/LICENSE-APACHE"
  install -m 0644 "${DESKTOP_FILE}" "${APPDIR}/anvilzip.desktop"
  install -m 0644 "${ICON_FILE}" "${APPDIR}/anvilzip.png"
  ln -sf "anvilzip.png" "${APPDIR}/.DirIcon"

  cat > "${APPDIR}/AppRun" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
HERE="$(dirname "$(readlink -f "$0")")"
exec "${HERE}/usr/bin/anvilzip" "$@"
EOF
  chmod 0755 "${APPDIR}/AppRun"

  APPIMAGE_OUT="${OUT_DIR}/AnvilZip-${VERSION}-x86_64.AppImage"
  rm -f "${APPIMAGE_OUT}"
  # Without an explicit runtime, appimagetool downloads one from a moving release.
  RUNTIME_ARGS=()
  if [ -n "${APPIMAGE_RUNTIME_FILE:-}" ]; then
    RUNTIME_ARGS=(--runtime-file "${APPIMAGE_RUNTIME_FILE}")
  fi
  ARCH=x86_64 APPIMAGE_EXTRACT_AND_RUN=1 appimagetool \
    "${RUNTIME_ARGS[@]}" "${APPDIR}" "${APPIMAGE_OUT}"
  chmod 0755 "${APPIMAGE_OUT}"
fi

# 3. Portable tarball (.tar.zst)
TAR_NAME="anvilzip-${VERSION}-linux-x64"
TAR_STAGE="${WORK_DIR}/${TAR_NAME}"
install -d "${TAR_STAGE}"
install -m 0755 "${GUI_BIN}" "${TAR_STAGE}/anvilzip"
install -m 0755 "${CLI_BIN}" "${TAR_STAGE}/anvilzip-cli"
install -m 0644 "${DESKTOP_FILE}" "${TAR_STAGE}/anvilzip.desktop"
install -m 0644 "${ICON_FILE}" "${TAR_STAGE}/anvilzip.png"
install -m 0644 "${LICENSE_MIT}" "${TAR_STAGE}/LICENSE-MIT"
install -m 0644 "${LICENSE_APACHE}" "${TAR_STAGE}/LICENSE-APACHE"

TAR_OUT="${OUT_DIR}/${TAR_NAME}.tar.zst"
rm -f "${TAR_OUT}"
tar -C "${WORK_DIR}" --owner=0 --group=0 --numeric-owner -cf - "${TAR_NAME}" | zstd -T0 -19 -f -o "${TAR_OUT}"
