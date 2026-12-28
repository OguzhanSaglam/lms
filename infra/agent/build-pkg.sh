#!/bin/sh
# macOS'ta tek dosyada Apple silicon + Intel kurulum paketi üretir. Kullanım: ./build-pkg.sh <arm64 dosyası> <amd64 dosyası> <sürüm> <çıktı.pkg>
# İmzalamak için: SIGN_APP="Developer ID Application: …" SIGN_PKG="Developer ID Installer: …"
set -eu
arm=$1 intel=$2 version=$3 out=$4
d=$(mktemp -d); trap 'rm -rf "$d"' EXIT
mkdir -p "$d/root/usr/local/bin" "$d/scripts"
lipo -create "$arm" "$intel" -output "$d/root/usr/local/bin/lms-agent"
chmod 755 "$d/root/usr/local/bin/lms-agent"
codesign --force --identifier local.kurum.lms-agent ${SIGN_APP:+--options runtime --timestamp} --sign "${SIGN_APP:--}" "$d/root/usr/local/bin/lms-agent"
cat >"$d/scripts/postinstall" <<'S'
#!/bin/sh
# Kayıtlıysa servisi yeni sürümle açar; "/Library/Application Support/LMS/setup.json" varsa cihazı kaydeder.
exec /usr/local/bin/lms-agent setup
S
chmod 755 "$d/scripts/postinstall"
pkgbuild --quiet --root "$d/root" --scripts "$d/scripts" --identifier local.kurum.lms-agent --version "$version" --ownership recommended ${SIGN_PKG:+--sign "$SIGN_PKG"} "$out"
