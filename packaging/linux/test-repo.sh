#!/bin/sh
# Installs AnvilZip from a repository made by build-repos.sh: the way the repository's
# index page tells a user to by hand, or with the install script when the third argument
# is `script` (/pages then holds the rendered scripts). Runs as root in a fresh container.
set -eu

manager=$1
url=$2
mode=${3:-manual}

add_by_hand() {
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
      ;;
    dnf)
      curl -fsSL "$url/anvilzip.repo" -o /etc/yum.repos.d/anvilzip.repo
      dnf install -y anvilzip
      ;;
    pacman)
      pacman-key --init
      curl -fsSL "$url/anvilzip.asc" -o /tmp/anvilzip.asc
      pacman-key --add /tmp/anvilzip.asc
      fingerprint=$(gpg --show-keys --with-colons /tmp/anvilzip.asc | awk -F: '/^fpr:/ {print $10; exit}')
      pacman-key --lsign-key "$fingerprint"
      printf '\n[anvilzip]\nSigLevel = Required\nServer = %s/arch/$arch\n' "$url" >> /etc/pacman.conf
      pacman -Syu --noconfirm anvilzip
      ;;
  esac
}

add_with_script() {
  # The slim Debian image lacks what the one-line command itself needs.
  if [ "$manager" = apt ]; then
    apt-get update
    apt-get install -y ca-certificates curl
  fi

  # A key with another fingerprint is refused before the repository is added.
  if output=$(cat /pages/wrong/install.sh | sh 2>&1); then
    echo "install.sh accepted a key with the wrong fingerprint" >&2
    exit 1
  fi
  printf '%s\n' "$output"
  printf '%s\n' "$output" | grep -q 'is not the expected one'
  test ! -e /etc/apt/sources.list.d/anvilzip.list
  test ! -e /etc/yum.repos.d/anvilzip.repo
  if [ "$manager" = pacman ]; then
    test "$(grep -c '^\[anvilzip\]' /etc/pacman.conf)" = 0
  fi

  cat /pages/install.sh | sh
  cat /pages/install.sh | sh
  if [ "$manager" = pacman ]; then
    test "$(grep -c '^\[anvilzip\]' /etc/pacman.conf)" = 1
  fi
}

case $manager in
  apt | dnf) thunar=/usr/libexec ;;
  pacman) thunar=/usr/lib/xfce4 ;;
  *)
    echo "unknown package manager: $manager" >&2
    exit 1
    ;;
esac

case $mode in
  manual) add_by_hand ;;
  script) add_with_script ;;
  *)
    echo "unknown mode: $mode" >&2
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
