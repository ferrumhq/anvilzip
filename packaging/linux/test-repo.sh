#!/bin/sh
# Adds a repository made by build-repos.sh and installs AnvilZip from it, the way the
# repository's index page tells a user to. Runs as root in a fresh container.
set -eu

manager=$1
url=$2

case $manager in
  apt)
    apt-get update
    apt-get install -y ca-certificates curl
    install -d /etc/apt/keyrings
    curl -fsSL "$url/anvilzip.asc" -o /etc/apt/keyrings/anvilzip.asc
    echo "deb [signed-by=/etc/apt/keyrings/anvilzip.asc] $url/apt stable main" \
      > /etc/apt/sources.list.d/anvilzip.list
    apt-get update
    apt-get install -y anvilzip
    thunar=/usr/libexec
    ;;
  dnf)
    curl -fsSL "$url/anvilzip.repo" -o /etc/yum.repos.d/anvilzip.repo
    dnf install -y anvilzip
    thunar=/usr/libexec
    ;;
  pacman)
    pacman-key --init
    curl -fsSL "$url/anvilzip.asc" -o /tmp/anvilzip.asc
    pacman-key --add /tmp/anvilzip.asc
    fingerprint=$(gpg --show-keys --with-colons /tmp/anvilzip.asc | awk -F: '/^fpr:/ {print $10; exit}')
    pacman-key --lsign-key "$fingerprint"
    printf '\n[anvilzip]\nSigLevel = Required\nServer = %s/arch/$arch\n' "$url" >> /etc/pacman.conf
    pacman -Syu --noconfirm anvilzip
    thunar=/usr/lib/xfce4
    ;;
  *)
    echo "unknown package manager: $manager" >&2
    exit 1
    ;;
esac

anvilzip --version
anvilzip-cli --version
test -f /usr/share/applications/anvilzip.desktop
test -x /usr/share/kio/servicemenus/anvilzip-archives.desktop
test -f /usr/share/nemo/actions/anvilzip-extract_here.nemo_action
test -f /usr/share/nautilus-python/extensions/anvilzip.py
test -x "$thunar/thunar-archive-plugin/anvilzip.tap"
