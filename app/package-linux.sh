#!/bin/bash
# Builds the Linux packages into dist/: antivirs-cli.deb, antivirs.deb (the desktop app) and a .tar.gz with both.
# They bring their own .NET, so nothing else has to be installed.
# usage: package-linux.sh [x64|arm64] [folder with already published programs: cli/, and all/ with both]
set -euo pipefail
app="$(cd "$(dirname "$0")" && pwd)"; repo="$(dirname "$app")"
arch="${1:-x64}"; ready="${2:-}"
case "$arch" in x64) deb=amd64 ;; arm64) deb=arm64 ;; *) echo "unknown architecture: $arch" >&2; exit 64 ;; esac
version="$(sed -n 's|.*<Version>\(.*\)</Version>.*|\1|p' "$app/Directory.Build.props" | tr -d '\r')"
out="$repo/dist"; mkdir -p "$out"
work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT

cli="$work/cli"; program="$work/program"
if [ -n "$ready" ]; then cp -r "$ready/cli" "$cli"; cp -r "$ready/all" "$program"
else
    # Both programs use the same .NET files, so they share one folder.
    dotnet publish "$app/src/AntiVirs.Cli" -c Release -f net10.0 -r "linux-$arch" --self-contained -o "$cli" --nologo -v q -p:DebugType=none
    cp -r "$cli" "$program"
    dotnet publish "$app/src/AntiVirs.Desktop" -c Release -r "linux-$arch" --self-contained -o "$program" --nologo -v q -p:DebugType=none
fi
rm -f "$cli/createdump" "$program/createdump"
find "$cli" "$program" -type d -exec chmod 755 {} +
find "$cli" "$program" -type f -exec chmod 644 {} +
chmod 755 "$cli/antivirs-cli" "$program/antivirs" "$program/antivirs-cli"
# A file that the two programs need in different versions could not be in one package only.
diff -rq "$cli" "$program" | grep -v "^Only in $program" && { echo "the programs do not share these files" >&2; exit 1; }

export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$repo" log -1 --format=%ct 2>/dev/null || date +%s)}"
pack() { tar --owner=0 --group=0 --numeric-owner --sort=name --mtime="@$SOURCE_DATE_EPOCH" -C "$1" -czf "$2" "$3"; }
sum() { (cd "$out" && sha256sum "$1" | tee "$1.sha256"); }

# .tar.gz: unpack and start
name="antiVirs-$version-linux-$arch"
mkdir "$work/tar"; cp -r "$program" "$work/tar/$name"
install -m 644 "$repo/LICENSE" "$repo/README.md" "$repo/README.zh-TW.md" "$app/THIRD-PARTY-NOTICES.txt" "$work/tar/$name/"
pack "$work/tar" "$out/$name.tar.gz" "$name"
sum "$name.tar.gz"

# Two .deb packages: antivirs-cli brings .NET and the command line, antivirs adds the desktop app to the same folder.
# deb <package> <folder with DEBIAN/ and usr/>      reads the fields that differ from standard input
deb() {
    local package="$1" root="$2" file="$1_${version}_$deb.deb"
    install -d "$root/DEBIAN" "$root/usr/share/doc/$package"
    { cat "$repo/LICENSE"; echo; echo "----"; echo; cat "$app/THIRD-PARTY-NOTICES.txt"; } > "$root/usr/share/doc/$package/copyright"
    find "$root/usr" -type f ! -perm 755 -exec chmod 644 {} +
    find "$root" -type d -exec chmod 755 {} +
    # dpkg's list of checksums. antiVirs uses it to recognise files of installed packages, itself included.
    (cd "$root" && find usr -type f -print0 | LC_ALL=C sort -z | xargs -0 md5sum > DEBIAN/md5sums)
    {
        cat <<EOF
Package: $package
Version: $version
Architecture: $deb
Maintainer: antiVirs contributors <74419035+RSMN574@users.noreply.github.com>
Installed-Size: $(du -sk "$root/usr" | cut -f1)
Section: utils
Priority: optional
Homepage: https://github.com/RSMN574/antiVirs
EOF
        cat
    } > "$root/DEBIAN/control"
    chmod 644 "$root/DEBIAN/control" "$root/DEBIAN/md5sums"
    dpkg-deb --root-owner-group -Zxz --build "$root" "$out/$file" >/dev/null
    sum "$file"
}

root="$work/deb-cli"
install -d "$root/usr/bin" "$root/usr/lib"
cp -r "$cli" "$root/usr/lib/antivirs"
ln -s ../lib/antivirs/antivirs-cli "$root/usr/bin/antivirs-cli"
deb antivirs-cli "$root" <<'EOF'
Depends: libc6 (>= 2.31), libgcc-s1, libstdc++6, libssl3t64 | libssl3 | libssl1.1, ca-certificates, tzdata
Suggests: antivirs, clamav
Description: scan files, find vulnerable packages and list SSH logins
 Scans files, compares installed packages with the security data of Debian and
 Ubuntu, and lists the addresses that logged in over SSH. It only reports and
 never moves or deletes a file. Messages are in Traditional Chinese.
 .
 The package antivirs adds a desktop app with monitoring and quarantine.
EOF

root="$work/deb-desktop"
install -d "$root/usr/bin" "$root/usr/lib" "$root/usr/share/applications" "$root/usr/share/icons/hicolor/256x256/apps"
cp -r "$program" "$root/usr/lib/antivirs"
(cd "$cli" && find . -type f -print0) | (cd "$root/usr/lib/antivirs" && xargs -0 rm)
find "$root/usr/lib/antivirs" -mindepth 1 -type d -empty -delete
ln -s ../lib/antivirs/antivirs "$root/usr/bin/antivirs"
install -m 644 "$app/src/AntiVirs.Desktop/Assets/app.png" "$root/usr/share/icons/hicolor/256x256/apps/antivirs.png"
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
deb antivirs "$root" <<EOF
Depends: antivirs-cli (= $version), libfontconfig1, libfreetype6, libx11-6, libxext6, libxi6, libxrandr2, libxcursor1, libice6, libsm6
Recommends: xdg-desktop-portal
Suggests: clamav
Description: antivirus companion with quarantine, vulnerability and privacy checks
 Scans files, watches for new files, programs and autostart entries, compares
 installed packages with the security data of Debian and Ubuntu, and shows
 which programs use the microphone or camera. Nothing is removed without a
 confirmation. The interface is in Traditional Chinese.
EOF
