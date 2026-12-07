#!/usr/bin/env bash
# Smart-card board check, run ON THE TEST HOST (uConsole) with the board's USB (CN13) plugged in
# and a CCID=ON firmware: reader, card, PIV objects, one signature, SSH key, SSH login.
# Every signature needs a B4 hold on the device ("PIV SIGN #n").
#
#   ./ccid_check.sh list      reader + ATR + PKCS#11 slots (opensc-tool, pkcs11-tool -L)
#   ./ccid_check.sh objects   PKCS#11 objects (certificate / public key of slot 9A)
#   ./ccid_check.sh sign      one ECDSA-SHA256 signature, verified with openssl against the card's public key
#   ./ccid_check.sh sshkey    the card key in OpenSSH format (ssh-keygen -D)
#   ./ccid_check.sh ssh       SSH login to a throw-away sshd on 127.0.0.1:2222 that trusts only the card key
#                             (nothing in ~/.ssh is changed; sshd serves one connection). No IdentitiesOnly:
#                             with it OpenSSH 9.2 does not offer the token key.
#
# Temporary files (host key, authorized_keys, PIN file) live in a private mktemp directory under
# $XDG_RUNTIME_DIR (or /tmp), never in the repository, and are removed on exit.
# PIV_PIN (default 123456, the published test PIN). The PIN reaches pkcs11-tool on its command line
# (visible in ps): fine only for that test PIN, never for a real one. Nothing secret is printed.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
MOD="${PKCS11_MODULE:-$( (ls /usr/lib/*/opensc-pkcs11.so /usr/lib/opensc-pkcs11.so /usr/lib/*/pkcs11/opensc-pkcs11.so 2>/dev/null || true) | head -1)}"
PIN="${PIV_PIN:-123456}"
[ -n "$MOD" ] || { echo "opensc-pkcs11.so not found" >&2; exit 1; }
umask 077
TMP="$(mktemp -d "${XDG_RUNTIME_DIR:-/tmp}/iv-ccid.XXXXXX")"
SSHD_PID=""
cleanup() {
  if [ -n "$SSHD_PID" ]; then kill "$SSHD_PID" 2>/dev/null || true; fi
  case "$TMP" in */iv-ccid.*) rm -rf -- "${TMP:?}" ;; esac
}
trap cleanup EXIT

askpass() {   # ssh asks for the PIN without a terminal: the helper cats a 0600 file, no PIN in shell code
  printf '%s\n' "$PIN" > "$TMP/pin"
  printf '#!/bin/sh\nexec cat %q\n' "$TMP/pin" > "$TMP/askpin.sh"
  chmod 700 "$TMP/askpin.sh"
}

case "${1:-list}" in
  list)
    opensc-tool -l
    opensc-tool -a || true
    pkcs11-tool --module "$MOD" -L
    ;;
  objects)
    pkcs11-tool --module "$MOD" -O
    ;;
  sign)
    head -c 64 /dev/urandom > "$TMP/msg.bin"
    pkcs11-tool --module "$MOD" --read-object --type pubkey --id 01 -o "$TMP/pub.der" >/dev/null
    openssl pkey -pubin -inform der -in "$TMP/pub.der" -out "$TMP/pub.pem"
    echo "hold B4 on the device (PIV SIGN)" >&2
    pkcs11-tool --module "$MOD" --login --pin "$PIN" --id 01 --sign --mechanism ECDSA-SHA256 \
      --signature-format openssl --input-file "$TMP/msg.bin" --output-file "$TMP/sig.der"
    openssl dgst -sha256 -verify "$TMP/pub.pem" -signature "$TMP/sig.der" "$TMP/msg.bin"
    ;;
  sshkey)
    ssh-keygen -D "$MOD"
    ;;
  ssh)
    ssh-keygen -D "$MOD" | head -1 > "$TMP/authorized_keys"
    chmod 600 "$TMP/authorized_keys"
    ssh-keygen -q -t ed25519 -N '' -f "$TMP/host_ed25519"
    cat > "$TMP/sshd_config" <<EOF
ListenAddress 127.0.0.1
Port 2222
HostKey $TMP/host_ed25519
AuthorizedKeysFile $TMP/authorized_keys
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
UsePAM no
StrictModes no
PidFile $TMP/sshd.pid
EOF
    # debug mode: one connection, no daemon re-exec (a non-root sshd in daemon mode drops connections)
    /usr/sbin/sshd -d -f "$TMP/sshd_config" > "$TMP/sshd.log" 2>&1 &
    SSHD_PID=$!
    sleep 1
    askpass
    echo "hold B4 on the device (PIV SIGN) for the SSH login" >&2
    SSH_ASKPASS="$TMP/askpin.sh" SSH_ASKPASS_REQUIRE=force DISPLAY="${DISPLAY:-:0}" \
      ssh -p 2222 -o PKCS11Provider="$MOD" -o PasswordAuthentication=no \
          -o UserKnownHostsFile="$TMP/known_hosts" -o StrictHostKeyChecking=accept-new \
          127.0.0.1 'echo "SSH login with the InkVault card key: OK ($(whoami)@$(hostname))"'
    ;;
  *)
    sed -n '2,18p' "$0"
    exit 2
    ;;
esac
