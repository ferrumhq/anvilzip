#!/bin/sh
# Installs AnvilZip from its signed package repository:
#   curl -fsSL https://ferrumhq.github.io/anvilzip/install.sh | sh
# The whole script is one function called on the last line, so a download that is cut
# short runs nothing.
set -eu

die() {
  printf 'AnvilZip was not installed: %s\n' "$1" >&2
  exit 1
}

main() {
  url='@REPO_URL@'
  fingerprint='@KEY_FINGERPRINT@'
  tag='@RELEASE_TAG@'
  appimage="https://github.com/ferrumhq/anvilzip/releases/download/$tag/AnvilZip-${tag#v}-x86_64.AppImage"

  case $(uname -m) in
    x86_64 | amd64) ;;
    *) die "the builds are for x86_64 only, and this system is $(uname -m).
AppImage of this release: $appimage" ;;
  esac

  glibc=$(getconf GNU_LIBC_VERSION 2>/dev/null) || glibc=
  version=${glibc#glibc }
  major=${version%%.*}
  minor=${version#*.}
  minor=${minor%%[!0-9]*}
  if [ -z "$glibc" ] || ! { [ "$major" -gt 2 ] || { [ "$major" -eq 2 ] && [ "$minor" -ge 35 ]; }; }; then
    die "the Linux builds need glibc 2.35 or newer, and this system has ${glibc:-another C library}.
AppImage of this release: $appimage"
  fi

  system=$( (. /etc/os-release && printf '%s' "${ID:-}") 2>/dev/null) || system=
  if [ -e /run/ostree-booted ] || [ "$system" = steamos ]; then
    die "the system is read-only, so packages cannot be added to it.
Use the AppImage instead: $appimage"
  fi

  if command -v apt-get >/dev/null 2>&1; then
    manager=apt
  elif command -v dnf >/dev/null 2>&1; then
    manager=dnf
  elif command -v pacman >/dev/null 2>&1; then
    manager=pacman
  else
    die "there is no apt, dnf or pacman here.
Use the AppImage instead: $appimage"
  fi

  if [ "$(id -u)" -eq 0 ]; then
    sudo=
  elif command -v sudo >/dev/null 2>&1; then
    sudo=sudo
  else
    die "installing a package needs root. Run this as root, or install sudo."
  fi
  command -v curl >/dev/null 2>&1 || die "curl is needed."

  # The package manager asks on the terminal. Its input must not be the pipe this
  # script arrives through.
  if (: </dev/tty) 2>/dev/null; then
    input=/dev/tty
    yes=
    noconfirm=
  else
    input=/dev/null
    yes=-y
    noconfirm=--noconfirm
  fi

  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  trap 'exit 1' HUP INT TERM

  if ! command -v gpg >/dev/null 2>&1; then
    echo "Installing gpg to check the signing key."
    case $manager in
      apt)
        $sudo apt-get update </dev/null
        $sudo apt-get install $yes gpg <"$input"
        ;;
      dnf) $sudo dnf install $yes gnupg2 <"$input" ;;
      pacman) die "gpg is needed to check the signing key." ;;
    esac
  fi

  # The key is checked before anything is added to the system.
  key="$tmp/anvilzip.asc"
  curl -fsSL "$url/anvilzip.asc" -o "$key"
  listing=$(gpg --homedir "$tmp" --batch --show-keys --with-colons "$key")
  keys=$(printf '%s\n' "$listing" | grep -c '^pub:') || keys=0
  actual=$(printf '%s\n' "$listing" | grep '^fpr:' | head -n 1 | cut -d: -f10)
  if [ "$keys" != 1 ] || [ "$actual" != "$fingerprint" ]; then
    die "the signing key at $url is not the expected one.
Expected: $fingerprint
Got: ${actual:-nothing}"
  fi

  "add_$manager"
  echo "AnvilZip is installed. Start it from the applications menu or with: anvilzip"
}

add_apt() {
  keyring=/etc/apt/keyrings/anvilzip.asc
  $sudo install -d -m 0755 /etc/apt/keyrings
  $sudo install -m 0644 "$key" "$keyring"
  echo "deb [signed-by=$keyring] $url/apt stable main" |
    $sudo tee /etc/apt/sources.list.d/anvilzip.list >/dev/null
  $sudo apt-get update </dev/null
  $sudo apt-get install $yes anvilzip <"$input"
}

add_dnf() {
  # dnf reads the checked copy of the key, never a second download of it.
  keyring=/etc/pki/rpm-gpg/RPM-GPG-KEY-anvilzip
  $sudo install -d -m 0755 /etc/pki/rpm-gpg
  $sudo install -m 0644 "$key" "$keyring"
  printf '%s\n' '[anvilzip]' 'name=AnvilZip' "baseurl=$url/rpm" 'enabled=1' \
    'gpgcheck=1' 'repo_gpgcheck=1' "gpgkey=file://$keyring" |
    $sudo tee /etc/yum.repos.d/anvilzip.repo >/dev/null
  $sudo dnf install $yes anvilzip <"$input"
}

add_pacman() {
  # Creates the local signing key on a system that has none yet.
  $sudo pacman-key --init </dev/null
  $sudo pacman-key --add "$key" </dev/null
  $sudo pacman-key --lsign-key "$fingerprint" </dev/null
  if ! grep -q '^\[anvilzip\]' /etc/pacman.conf; then
    printf '\n[anvilzip]\nSigLevel = Required\nServer = %s/arch/$arch\n' "$url" |
      $sudo tee -a /etc/pacman.conf >/dev/null
  fi
  # Only the AnvilZip list is synced, through a configuration that names no other
  # repository. The other lists stay as they were, so -S takes AnvilZip and what it
  # lacks and leaves the installed packages alone.
  own="$tmp/pacman.conf"
  awk '/^[[:space:]]*\[/ { keep = /^[[:space:]]*\[(options|anvilzip)\]/ } keep' \
    /etc/pacman.conf >"$own"
  $sudo pacman --config "$own" -Sy </dev/null
  $sudo pacman -S --needed $noconfirm anvilzip <"$input"
}

main
