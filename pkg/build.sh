#!/bin/bash
# Construye fingerward-<versión>.pkg: binario universal firmado (Developer ID, hardened runtime),
# .pkg firmado, notarizado y con staple. Sin certificados Developer ID genera un .pkg sin firmar, solo para probar.
# Requiere los certificados "Developer ID Application" e "Developer ID Installer" en el llavero y, para notarizar,
# `xcrun notarytool store-credentials notarytool` hecho una vez o APPLE_ID, APPLE_PASSWORD y APPLE_TEAM_ID en el entorno (CI).
set -euo pipefail
cd "$(dirname "$0")/.."

label=com.fingerward.agent
version=${VERSION:-$(git describe --tags --always | sed 's/^v//')}
app_id=$(security find-identity -v -p codesigning | sed -n 's/.*"\(Developer ID Application:[^"]*\)".*/\1/p' | head -1)
inst_id=$(security find-identity -v | sed -n 's/.*"\(Developer ID Installer:[^"]*\)".*/\1/p' | head -1)
out="fingerward-$version.pkg"
root=.build/pkgroot

swift build -c release -q --arch arm64 --arch x86_64
products=$(swift build -c release --arch arm64 --arch x86_64 --show-bin-path)
bin=$products/fingerward
strings=fingerward_fingerward.bundle # traducciones: el binario las busca en su misma carpeta

rm -rf "$root"
install -d "$root/usr/local/bin" "$root/Library/LaunchAgents"
install -m 755 "$bin" pkg/fingerward-uninstall "$root/usr/local/bin/"
install -m 644 "pkg/$label.plist" "$root/Library/LaunchAgents/"
cp -R "$products/$strings" "$root/usr/local/bin/"
xattr -cr "$root" # sin esto pkgbuild mete archivos ._* (atributos extendidos)

if [ -z "$app_id" ] || [ -z "$inst_id" ]; then
  echo "AVISO: sin certificados Developer ID; .pkg sin firmar ni notarizar." >&2
  pkgbuild --root "$root" --scripts pkg/scripts --identifier "$label" --version "$version" --install-location / "$out"
  exit 0
fi

codesign --force --sign "$app_id" --timestamp "$root/usr/local/bin/$strings"
codesign --force --sign "$app_id" --options runtime --timestamp "$root/usr/local/bin/fingerward"
pkgbuild --root "$root" --scripts pkg/scripts --identifier "$label" --version "$version" --install-location / \
  --sign "$inst_id" "$out"
if [ -n "${APPLE_ID:-}" ]; then
  xcrun notarytool submit "$out" --apple-id "$APPLE_ID" --password "$APPLE_PASSWORD" --team-id "$APPLE_TEAM_ID" --wait
else
  xcrun notarytool submit "$out" --keychain-profile notarytool --wait
fi
xcrun stapler staple "$out"
spctl -a -vv -t install "$out"
echo "Listo: $out"
