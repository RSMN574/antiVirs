#!/bin/bash
# Builds the Linux packages into dist/: a .deb and a .tar.gz with the desktop app and antivirs-cli.
# They bring their own .NET, so nothing else has to be installed.
# usage: package-linux.sh [x64|arm64] [folder with an already published program]
set -euo pipefail
app="$(cd "$(dirname "$0")" && pwd)"; repo="$(dirname "$app")"
arch="${1:-x64}"; ready="${2:-}"
case "$arch" in x64) deb=amd64 ;; arm64) deb=arm64 ;; *) echo "unknown architecture: $arch" >&2; exit 64 ;; esac
version="$(sed -n 's|.*<Version>\(.*\)</Version>.*|\1|p' "$app/Directory.Build.props" | tr -d '\r')"
out="$repo/dist"; mkdir -p "$out"
work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT

program="$work/program"
if [ -n "$ready" ]; then cp -r "$ready" "$program"
else
    # Both programs use the same .NET files, so they share one folder.
    dotnet publish "$app/src/AntiVirs.Cli" -c Release -f net10.0 -r "linux-$arch" --self-contained -o "$program" --nologo -v q -p:DebugType=none
    dotnet publish "$app/src/AntiVirs.Desktop" -c Release -r "linux-$arch" --self-contained -o "$program" --nologo -v q -p:DebugType=none
fi
rm -f "$program/createdump"
find "$program" -type d -exec chmod 755 {} +
find "$program" -type f -exec chmod 644 {} +
chmod 755 "$program/antivirs" "$program/antivirs-cli"

export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$repo" log -1 --format=%ct 2>/dev/null || date +%s)}"
pack() { tar --owner=0 --group=0 --numeric-owner --sort=name --mtime="@$SOURCE_DATE_EPOCH" -C "$1" -czf "$2" "$3"; }
sum() { (cd "$out" && sha256sum "$1" | tee "$1.sha256"); }

# .tar.gz: unpack and start
name="antiVirs-$version-linux-$arch"
mkdir "$work/tar"; cp -r "$program" "$work/tar/$name"
install -m 644 "$repo/LICENSE" "$repo/README.md" "$repo/README.zh-TW.md" "$app/THIRD-PARTY-NOTICES.txt" "$work/tar/$name/"
pack "$work/tar" "$out/$name.tar.gz" "$name"
sum "$name.tar.gz"

# .deb
root="$work/deb"
install -d "$root/DEBIAN" "$root/usr/bin" "$root/usr/lib" "$root/usr/share/applications" "$root/usr/share/icons/hicolor/256x256/apps" "$root/usr/share/doc/antivirs"
cp -r "$program" "$root/usr/lib/antivirs"
ln -s ../lib/antivirs/antivirs "$root/usr/bin/antivirs"
ln -s ../lib/antivirs/antivirs-cli "$root/usr/bin/antivirs-cli"
install -m 644 "$app/src/AntiVirs.Desktop/Assets/app.png" "$root/usr/share/icons/hicolor/256x256/apps/antivirs.png"
{ cat "$repo/LICENSE"; echo; echo "----"; echo; cat "$app/THIRD-PARTY-NOTICES.txt"; } > "$root/usr/share/doc/antivirs/copyright"
cat > "$root/usr/share/applications/antivirs.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=antiVirs
GenericName=Antivirus companion
GenericName[zh_TW]=防毒輔助程式
Comment=Scan files, watch for new threats and find software that needs updates
Comment[zh_TW]=掃描檔案、監控新威脅、找出該更新的軟體
Exec=antivirs
Icon=antivirs
Terminal=false
Categories=System;Security;
Keywords=virus;malware;security;scan;防毒;掃描;漏洞;
StartupWMClass=antivirs
EOF
find "$root/usr" -type f ! -perm 755 -exec chmod 644 {} +
find "$root" -type d -exec chmod 755 {} +
# dpkg's list of checksums. antiVirs uses it to recognise files of installed packages, itself included.
(cd "$root" && find usr -type f -print0 | LC_ALL=C sort -z | xargs -0 md5sum > DEBIAN/md5sums)
cat > "$root/DEBIAN/control" <<EOF
Package: antivirs
Version: $version
Architecture: $deb
Maintainer: antiVirs contributors <74419035+RSMN574@users.noreply.github.com>
Installed-Size: $(du -sk "$root/usr" | cut -f1)
Depends: libc6 (>= 2.31), libgcc-s1, libstdc++6, libssl3t64 | libssl3 | libssl1.1, ca-certificates, tzdata, libfontconfig1, libfreetype6, libx11-6, libxext6, libxi6, libxrandr2, libxcursor1, libice6, libsm6
Recommends: xdg-desktop-portal
Suggests: clamav
Section: utils
Priority: optional
Homepage: https://github.com/RSMN574/antiVirs
Description: antivirus companion with quarantine, vulnerability and privacy checks
 Scans files, watches for new files, programs and autostart entries, compares
 installed packages with the security data of Debian and Ubuntu, and shows
 which programs use the microphone or camera. Nothing is removed without a
 confirmation. The interface is in Traditional Chinese.
 .
 antivirs-cli does the same checks on computers without a desktop, and lists
 the addresses that logged in over SSH.
EOF
chmod 644 "$root/DEBIAN/control" "$root/DEBIAN/md5sums"
file="antivirs_${version}_$deb.deb"
dpkg-deb --root-owner-group -Zxz --build "$root" "$out/$file" >/dev/null
sum "$file"
