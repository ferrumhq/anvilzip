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
ICON_FILE="${REPO_ROOT}/packaging/icons/anvilzip.png"
LICENSE_MIT="${REPO_ROOT}/LICENSE-MIT"
LICENSE_APACHE="${REPO_ROOT}/LICENSE-APACHE"
# The release binaries read RAR, so every package carries the license of that code.
LICENSE_UNRAR="${REPO_ROOT}/packaging/windows/license-unrar.txt"

for required in "${GUI_BIN}" "${CLI_BIN}" "${ICON_FILE}" "${LICENSE_MIT}" "${LICENSE_APACHE}" "${LICENSE_UNRAR}"; do
  if [[ ! -f "${required}" ]]; then
    echo "Missing required file: ${required}" >&2
    exit 1
  fi
done

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR}"' EXIT

if ! command -v nfpm >/dev/null 2>&1; then
  echo "nfpm is required to build the .deb, .rpm and Arch packages" >&2
  exit 1
fi

# 1. System packages. The program writes its own desktop entry and file manager menus, so they
# match what its Settings expect.
EXPORT="${WORK_DIR}/export"
"${GUI_BIN}" --export-linux-integration "${EXPORT}"
PKG_ROOT="${WORK_DIR}/root/usr"
install -d "${PKG_ROOT}/bin" \
  "${PKG_ROOT}/share/icons/hicolor/256x256/apps" \
  "${PKG_ROOT}/share/doc/anvilzip"
cp -a "${EXPORT}/share/." "${PKG_ROOT}/share/"
install -m 0755 "${GUI_BIN}" "${PKG_ROOT}/bin/anvilzip"
install -m 0755 "${CLI_BIN}" "${PKG_ROOT}/bin/anvilzip-cli"
install -m 0644 "${ICON_FILE}" "${PKG_ROOT}/share/icons/hicolor/256x256/apps/anvilzip.png"
install -m 0644 "${LICENSE_MIT}" "${PKG_ROOT}/share/doc/anvilzip/LICENSE-MIT"
install -m 0644 "${LICENSE_APACHE}" "${PKG_ROOT}/share/doc/anvilzip/LICENSE-APACHE"
install -m 0644 "${LICENSE_UNRAR}" "${PKG_ROOT}/share/doc/anvilzip/LICENSE-UNRAR"
DESKTOP_FILE="${WORK_DIR}/anvilzip.desktop"
sed 's|^Exec=/usr/bin/anvilzip |Exec=anvilzip |' \
  "${EXPORT}/share/applications/anvilzip.desktop" > "${DESKTOP_FILE}"

# The newest glibc symbol the binaries use: the package managers then refuse an older system
# instead of installing programs that cannot start there.
GLIBC_MIN="$(objdump -T "${GUI_BIN}" "${CLI_BIN}" | grep -o 'GLIBC_[0-9][0-9.]*' | sort -uV | tail -n 1)"
GLIBC_MIN="${GLIBC_MIN#GLIBC_}"

# Usage: build_package <packager> <output> <version lines> <thunar directory> <dependency lines>
# Thunar's archive plugin looks for its wrapper in a directory that differs between systems.
build_package() {
  cat > "${WORK_DIR}/nfpm-$1.yaml" <<EOF
name: anvilzip
arch: amd64
platform: linux
$3
section: utils
priority: optional
maintainer: "FerrumHQ <noreply@github.com>"
homepage: https://github.com/ferrumhq/anvilzip
license: MIT OR Apache-2.0
description: |-
  Security-first archive manager written in Rust
  Sandboxed archive manager for ZIP, 7Z, TAR.ZST, TAR.GZ, TAR.XZ and, read-only, RAR.
contents:
  - src: "${PKG_ROOT}/"
    dst: /usr
    type: tree
  - src: "${EXPORT}/libexec/thunar-archive-plugin/anvilzip.tap"
    dst: $4/thunar-archive-plugin/anvilzip.tap
$5
EOF
  nfpm package --config "${WORK_DIR}/nfpm-$1.yaml" --packager "$1" --target "$2"
}

build_package deb "${OUT_DIR}/anvilzip_${VERSION}_amd64.deb" \
  "version: \"${VERSION}\"" /usr/libexec \
  "depends:
  - libc6 (>= ${GLIBC_MIN})
  - libgcc-s1
  - libxkbcommon0
  - libwayland-client0
  - libxcb1
  - libxcb-render0
  - libxcb-shape0
  - libxcb-xfixes0
recommends:
  - python3-nautilus"

build_package rpm "${OUT_DIR}/anvilzip-${VERSION}-1.x86_64.rpm" \
  "version: \"${VERSION}\"" /usr/libexec \
  "depends:
  - glibc >= ${GLIBC_MIN}
  - libgcc
  - libxkbcommon
  - libwayland-client
  - libxcb
recommends:
  - nautilus-python"

# nfpm leaves a pre-release suffix out of an Arch `pkgver`, so the whole version is passed as
# one: `0.1.0beta.3` sorts before `0.1.0`.
build_package archlinux "${OUT_DIR}/anvilzip-${VERSION}-1-x86_64.pkg.tar.zst" \
  "version: \"${VERSION/-/}\"
version_schema: none" /usr/lib/xfce4 \
  "depends:
  - glibc>=${GLIBC_MIN}
  - gcc-libs
  - libxkbcommon
  - wayland
  - libxcb
suggests:
  - 'python-nautilus: AnvilZip menu in GNOME Files'"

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
  install -m 0644 "${LICENSE_UNRAR}" "${APPDIR}/usr/share/doc/anvilzip/LICENSE-UNRAR"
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
install -m 0644 "${LICENSE_UNRAR}" "${TAR_STAGE}/LICENSE-UNRAR"

TAR_OUT="${OUT_DIR}/${TAR_NAME}.tar.zst"
rm -f "${TAR_OUT}"
tar -C "${WORK_DIR}" --owner=0 --group=0 --numeric-owner -cf - "${TAR_NAME}" | zstd -T0 -19 -f -o "${TAR_OUT}"
