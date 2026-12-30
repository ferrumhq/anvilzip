#!/usr/bin/env bash
# Builds signed apt, dnf and pacman repositories from the packages of one release.
set -euo pipefail

if [[ $# -ne 3 || -z "${REPO_KEY_ID:-}" ]]; then
  echo "Usage: REPO_KEY_ID=<signing key> $0 <packages_dir> <out_dir> <base_url>" >&2
  exit 1
fi

PACKAGES="$(cd "$1" && pwd)"
mkdir -p "$2"
OUT="$(cd "$2" && pwd)"
URL="${3%/}"

sign() {
  gpg --batch --yes --local-user "${REPO_KEY_ID}" "$@"
}

# apt
APT="${OUT}/apt"
INDEX="dists/stable/main/binary-amd64"
install -d "${APT}/pool/main" "${APT}/${INDEX}"
cp "${PACKAGES}"/anvilzip_*_amd64.deb "${APT}/pool/main/"
(
  cd "${APT}"
  apt-ftparchive packages pool > "${INDEX}/Packages"
  gzip -9 -n -c "${INDEX}/Packages" > "${INDEX}/Packages.gz"
  release="$(mktemp)"
  apt-ftparchive \
    -o APT::FTPArchive::Release::Origin=AnvilZip \
    -o APT::FTPArchive::Release::Label=AnvilZip \
    -o APT::FTPArchive::Release::Suite=stable \
    -o APT::FTPArchive::Release::Codename=stable \
    -o APT::FTPArchive::Release::Components=main \
    -o APT::FTPArchive::Release::Architectures=amd64 \
    release dists/stable > "${release}"
  install -m 0644 "${release}" dists/stable/Release
  sign --clearsign --output dists/stable/InRelease dists/stable/Release
  sign --armor --detach-sign --output dists/stable/Release.gpg dists/stable/Release
)

# dnf
RPM="${OUT}/rpm"
install -d "${RPM}"
cp "${PACKAGES}"/anvilzip-*.x86_64.rpm "${RPM}/"
rpmsign --define "_gpg_name ${REPO_KEY_ID}" --addsign "${RPM}"/*.rpm
createrepo_c "${RPM}"
sign --armor --detach-sign --output "${RPM}/repodata/repomd.xml.asc" "${RPM}/repodata/repomd.xml"

# pacman
ARCH="${OUT}/arch/x86_64"
install -d "${ARCH}"
cp "${PACKAGES}"/anvilzip-*-x86_64.pkg.tar.zst "${ARCH}/"
(
  cd "${ARCH}"
  for package in *.pkg.tar.zst; do
    sign --detach-sign --output "${package}.sig" "${package}"
  done
  repo-add --sign --key "${REPO_KEY_ID}" anvilzip.db.tar.gz ./*.pkg.tar.zst
  # repo-add leaves symlinks, which a static web host does not serve.
  for name in db files; do
    cp --remove-destination "anvilzip.${name}.tar.gz" "anvilzip.${name}"
    cp --remove-destination "anvilzip.${name}.tar.gz.sig" "anvilzip.${name}.sig"
  done
)

gpg --armor --export "${REPO_KEY_ID}" > "${OUT}/anvilzip.asc"
FINGERPRINT="$(gpg --with-colons --fingerprint "${REPO_KEY_ID}" | awk -F: '/^fpr:/ {print $10; exit}')"

cat > "${OUT}/anvilzip.repo" <<EOF
[anvilzip]
name=AnvilZip
baseurl=${URL}/rpm
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=${URL}/anvilzip.asc
EOF

cat > "${OUT}/index.html" <<EOF
<!doctype html>
<html lang="en">
<meta charset="utf-8">
<title>AnvilZip packages</title>
<h1>AnvilZip packages</h1>
<p>Install with one command. Linux:</p>
<pre>curl -fsSL ${URL}/install.sh | sh</pre>
<p>Windows, in PowerShell:</p>
<pre>irm ${URL}/install.ps1 | iex</pre>
<p>Or add the repository by hand.</p>
<p>Signing key fingerprint: <code>${FINGERPRINT}</code></p>
<h2>Debian, Ubuntu, Mint</h2>
<pre>sudo install -d /etc/apt/keyrings
curl -fsSL ${URL}/anvilzip.asc | sudo tee /etc/apt/keyrings/anvilzip.asc > /dev/null
echo "deb [signed-by=/etc/apt/keyrings/anvilzip.asc] ${URL}/apt stable main" | sudo tee /etc/apt/sources.list.d/anvilzip.list
sudo apt update
sudo apt install anvilzip</pre>
<h2>Fedora</h2>
<pre>sudo curl -fsSL ${URL}/anvilzip.repo -o /etc/yum.repos.d/anvilzip.repo
sudo dnf install anvilzip</pre>
<h2>Arch and derivatives</h2>
<pre>curl -fsSL ${URL}/anvilzip.asc | sudo pacman-key --add -
sudo pacman-key --lsign-key ${FINGERPRINT}
printf '\n[anvilzip]\nSigLevel = Required\nServer = ${URL}/arch/\$arch\n' | sudo tee -a /etc/pacman.conf
conf=\$(mktemp)
printf '[options]\nArchitecture = auto\n[anvilzip]\nSigLevel = Required\nServer = ${URL}/arch/\$arch\n' > "\$conf"
sudo pacman --config "\$conf" -Sy
rm "\$conf"
sudo pacman -S --needed anvilzip</pre>
</html>
EOF
