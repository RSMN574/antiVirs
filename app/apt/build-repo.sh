#!/bin/bash
# Builds a signed apt repository from .deb files. It signs with the only secret key in the GnuPG home folder.
# usage: build-repo.sh <folder with .deb files> <new folder> <address the repository will have>
set -euo pipefail
debs="$(realpath "$1")"; out="$2"; url="${3%/}"
mkdir -p "$out"; [ -z "$(ls -A "$out")" ] || { echo "not empty: $out" >&2; exit 64; }
cd "$out"

mkdir -p pool/main; cp "$debs"/*.deb pool/main/
for arch in amd64 arm64; do
    index="dists/stable/main/binary-$arch"; mkdir -p "$index"
    apt-ftparchive --arch "$arch" packages pool > "$index/Packages"
    [ -s "$index/Packages" ] || { echo "no packages for $arch" >&2; exit 1; }
    gzip -9nk "$index/Packages"; xz -k "$index/Packages"
done
field() { echo "-o=APT::FTPArchive::Release::$1=$2"; }
apt-ftparchive "$(field Origin antiVirs)" "$(field Label antiVirs)" "$(field Suite stable)" "$(field Codename stable)" \
    "$(field Architectures 'amd64 arm64')" "$(field Components main)" "$(field Acquire-By-Hash yes)" release dists/stable > "$OLDPWD/Release.$$"
mv "$OLDPWD/Release.$$" dists/stable/Release
# Under their checksum the lists fit the signed Release file even while a cache still holds older ones.
for list in dists/stable/main/binary-*/Packages*; do
    mkdir -p "${list%/*}/by-hash/SHA256"; cp "$list" "${list%/*}/by-hash/SHA256/$(sha256sum < "$list" | cut -d' ' -f1)"
done
sign() { gpg --batch --yes --digest-algo SHA512 "$@"; }
sign --clearsign -o dists/stable/InRelease dists/stable/Release
sign --armor --detach-sign -o dists/stable/Release.gpg dists/stable/Release

# One file with the address and the key in it is all that a computer needs.
gpg --batch --armor --export > antivirs.asc
{
    printf 'Types: deb\nURIs: %s\nSuites: stable\nComponents: main\nSigned-By:\n' "$url"
    sed 's/^$/./; s/^/ /' antivirs.asc
} > antivirs.sources
cat > index.html <<E2
<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>antiVirs apt</title>
<style>body{font:16px/1.6 system-ui,sans-serif;max-width:46rem;margin:3rem auto;padding:0 1rem}pre{background:#8882;padding:1rem;overflow:auto}</style>
<h1>antiVirs apt</h1>
<p>Debian、Ubuntu 與衍生版 · Debian, Ubuntu and relatives (amd64, arm64)</p>
<pre>sudo curl -fsSLo /etc/apt/sources.list.d/antivirs.sources $url/antivirs.sources
sudo apt update
sudo apt install antivirs-cli    # 命令列 · command line
sudo apt install antivirs        # 桌面程式 · desktop app</pre>
<p><a href="https://github.com/RSMN574/antiVirs">github.com/RSMN574/antiVirs</a></p>
E2
gpg --batch --verify dists/stable/InRelease
