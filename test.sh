#!/bin/bash
# Test de extremo a extremo sin Bitwarden ni Touch ID.
# Usa el build debug: FINGERWARD_TEST_KEYS carga llaves desde archivos y FINGERWARD_TEST_APPROVE responde al diálogo.
set -euo pipefail
cd "$(dirname "$0")"
swift build -q
bin="$PWD/.build/debug/fingerward"

tmp=$(mktemp -d /tmp/fingerward.XXXX)
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$tmp"' EXIT
fail() { echo "FALLO: $1"; cat "$tmp/log" 2>/dev/null; exit 1; }

ssh-keygen -q -t ed25519 -N "" -C "" -f "$tmp/llave-prueba"
mv "$tmp/llave-prueba" "$tmp/llave-prueba.priv" # ssh-keygen y git solo pueden firmar a través del agente
echo "yo@test $(cut -d' ' -f1,2 "$tmp/llave-prueba.pub")" > "$tmp/allowed"

start_agent() {
  HOME="$tmp" FINGERWARD_SOCKET="$tmp/a.sock" FINGERWARD_TEST_KEYS="$tmp/llave-prueba.priv" FINGERWARD_TEST_APPROVE="$1" \
    "$bin" 2>"$tmp/log" &
  for _ in $(seq 50); do [ -S "$tmp/a.sock" ] && return; sleep 0.1; done
  fail "el agente no arrancó"
}
stop_agent() { kill %1; wait %1 2>/dev/null || true; rm -f "$tmp/a.sock"; }
export SSH_AUTH_SOCK="$tmp/a.sock"

# 1. Aprobado: lista, firma SSHSIG válida y commit de git firmado y verificado.
start_agent 1
ssh-add -L | grep -q "$(cut -d' ' -f2 "$tmp/llave-prueba.pub")" || fail "no lista la llave"

echo "hola" > "$tmp/msg"
ssh-keygen -Y sign -n file -f "$tmp/llave-prueba.pub" "$tmp/msg" 2>/dev/null || fail "no firmó"
ssh-keygen -Y verify -f "$tmp/allowed" -I yo@test -n file -s "$tmp/msg.sig" < "$tmp/msg" >/dev/null || fail "firma inválida"

repo="$tmp/repo"; mkdir "$repo"; cd "$repo"; git init -q
git config user.email yo@test; git config user.name Test
git config gpg.format ssh; git config user.signingkey "$tmp/llave-prueba.pub"
git config gpg.ssh.allowedSignersFile "$tmp/allowed"
git commit -q -S --allow-empty -m "commit de prueba" || fail "git no pudo firmar el commit"
git verify-commit HEAD 2>/dev/null || fail "git no verifica la firma del commit"
cd - >/dev/null
grep -q "aprobado: firmar un commit con «llave-prueba.priv» desde .* (verificado: true)" "$tmp/log" \
  || fail "no identificó o no verificó el contenido del commit"
stop_agent

# 2. Rechazado: no firma.
rm -f "$tmp/msg.sig"
start_agent 0
ssh-keygen -Y sign -n file -f "$tmp/llave-prueba.pub" "$tmp/msg" 2>/dev/null && fail "firmó sin aprobación"
grep -q "rechazado" "$tmp/log" || fail "no registró el rechazo"
stop_agent

# 3. Secure Enclave: guardar y recuperar llaves cifradas (sin biometría, solo en el test).
# Las máquinas virtuales de GitHub Actions no tienen Secure Enclave: ahí se salta.
if [ -z "${CI:-}" ]; then
  mkdir -p "$tmp/.ssh"
  HOME="$tmp" FINGERWARD_TEST_NO_BIOMETRY=1 "$bin" --selftest-enclave 2>>"$tmp/log" || fail "el Secure Enclave no guardó o no recuperó las llaves"
  [ "$(stat -f %Lp "$tmp/.ssh/fingerward.vault")" = 600 ] || fail "el archivo de llaves cifradas no es privado"
fi

# 4. Selección de llaves por servidor (campo "hosts" de Bitwarden).
"$bin" --selftest-hosts || fail "la selección de llaves por servidor no funciona"

# 5. Configuración: los bloques de ~/.ssh/config y ~/.zshrc se añaden una vez, con copia del original.
mkdir -p "$tmp/setup"
HOME="$tmp/setup" "$bin" --selftest-setup || fail "la configuración no edita bien ~/.ssh/config o ~/.zshrc"

# 6. Idioma: el del sistema, o el que fuerce FINGERWARD_LANG; sin traducción, inglés.
l10n() { env -u FINGERWARD_LANG "$@" "$bin" --selftest-l10n -AppleLanguages "(${sys:-en})"; }
[ "$(sys=es-PE l10n)" = "Recordar para X hasta bloquear" ] || fail "no usa el idioma del sistema"
[ "$(sys=fr l10n)" = "Remember for X until lock" ] || fail "un idioma sin traducción no cae en inglés"
[ "$(sys=es l10n FINGERWARD_LANG=en)" = "Remember for X until lock" ] || fail "FINGERWARD_LANG=en no fuerza inglés"
[ "$(sys=en l10n FINGERWARD_LANG=es)" = "Recordar para X hasta bloquear" ] || fail "FINGERWARD_LANG=es no fuerza español"
strings_keys() { plutil -convert xml1 -o - "$1" | grep '<key>' | sort; }
for f in Sources/fingerward/Localization/*.lproj/Localizable.strings; do
  [ "$(strings_keys "$f")" = "$(strings_keys Sources/fingerward/Localization/en.lproj/Localizable.strings)" ] \
    || fail "$f no tiene las mismas claves que en.lproj"
done

# 7. "Recordar hasta bloquear": con la ventana real, marcada la casilla no se vuelve a preguntar.
HOME="$tmp" FINGERWARD_TEST_KEYS="$tmp/llave-prueba.priv" FINGERWARD_TEST_NO_BIOMETRY=1 \
  "$bin" --selftest-remember 2>"$tmp/log" || fail "no respeta «recordar hasta bloquear»"
grep -q "se pregunta: usar la llave «ssh github» desde Python \[ssh ← git ← Python\]: nada recordado" "$tmp/log" \
  || fail "no registra por qué se pregunta"
grep -q "sin preguntar: .*aprobación recordada" "$tmp/log" || fail "no registra el uso de la aprobación recordada"

echo "OK: recordar hasta bloquear, configuración, idioma del sistema y FINGERWARD_LANG, llaves por servidor, Secure Enclave guarda y recupera llaves, lista llaves, firma Ed25519 válida, commit de git firmado con contenido verificado, rechazo bloquea"
