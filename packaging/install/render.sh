#!/usr/bin/env bash
# Fills the install scripts with the values of one release and writes them into the
# directory that is published next to the repository's public key.
set -euo pipefail

if [[ $# -ne 6 ]]; then
  echo "Usage: $0 <pages_dir> <repo_url> <release_tag> <key_fingerprint> <setup_url> <setup_sha256>" >&2
  exit 1
fi

TEMPLATES="$(cd "$(dirname "$0")" && pwd)"
OUT="$1"
REPO_URL="${2%/}"
RELEASE_TAG="$3"
KEY_FINGERPRINT="$4"
SETUP_URL="$5"
SETUP_SHA256="$6"

# The patterns also keep the values safe inside the scripts' quotes and the sed program.
require() {
  if [[ ! ${!1} =~ $2 ]]; then
    echo "render.sh: missing or malformed $1: '${!1}'" >&2
    exit 1
  fi
}
require REPO_URL '^https?://[A-Za-z0-9._:/-]+$'
require RELEASE_TAG '^v[0-9A-Za-z.-]+$'
require KEY_FINGERPRINT '^[0-9A-F]{40}$'
require SETUP_URL '^https?://[A-Za-z0-9._:/-]+$'
require SETUP_SHA256 '^[0-9a-fA-F]{64}$'

mkdir -p "${OUT}"
for name in install.sh install.ps1; do
  sed \
    -e "s|@REPO_URL@|${REPO_URL}|g" \
    -e "s|@RELEASE_TAG@|${RELEASE_TAG}|g" \
    -e "s|@KEY_FINGERPRINT@|${KEY_FINGERPRINT}|g" \
    -e "s|@SETUP_URL@|${SETUP_URL}|g" \
    -e "s|@SETUP_SHA256@|${SETUP_SHA256}|g" \
    "${TEMPLATES}/${name}" > "${OUT}/${name}"
  if grep -nE '@[A-Z0-9_]+@' "${OUT}/${name}" >&2; then
    echo "render.sh: ${name} still has a placeholder" >&2
    exit 1
  fi
done
