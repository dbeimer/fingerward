#!/bin/bash
# Compila en release, instala el binario y lo deja corriendo con launchd al iniciar sesión.
# Desinstalar: ./install.sh uninstall
set -euo pipefail
cd "$(dirname "$0")"

label=com.fingerward.agent
bin="$HOME/.local/bin/fingerward"
plist="$HOME/Library/LaunchAgents/$label.plist"
strings=fingerward_fingerward.bundle # traducciones: el binario las busca en su misma carpeta

launchctl bootout "gui/$(id -u)/$label" 2>/dev/null || true

if [ "${1:-}" = uninstall ]; then
  rm -f "$plist" "$bin" "$HOME/.ssh/fingerward.sock"
  rm -rf "$(dirname "$bin")/$strings"
  echo "Desinstalado. Quita los bloques entre «# fingerward» y «# /fingerward» de ~/.ssh/config y ~/.zshrc."
  exit 0
fi

swift build -c release -q
mkdir -p "$(dirname "$bin")" "$(dirname "$plist")"
cp .build/release/fingerward "$bin"
rm -rf "$(dirname "$bin")/$strings"
cp -R ".build/release/$strings" "$(dirname "$bin")/"

cat > "$plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$label</string>
  <key>ProgramArguments</key><array><string>$bin</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardErrorPath</key><string>$HOME/Library/Logs/fingerward.log</string>
</dict>
</plist>
EOF

launchctl bootstrap "gui/$(id -u)" "$plist"
echo "Instalado. Socket: $HOME/.ssh/fingerward.sock"
echo "Log: $HOME/Library/Logs/fingerward.log"
