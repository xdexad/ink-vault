#!/usr/bin/env bash
# Build the desktop-app release: release/dist/inkvault-host-<version>.tar.gz (+ .sha256).
#
#   release/build.sh            version from host/inkvault_app/__init__.py
#   VERSION=0.2.0 release/build.sh
#
# Contents: install.sh, README.md (the project README, images linked to GitHub), CHANGELOG.md, docs/INSTALL.md,
# docs/USER_GUIDE.md, LICENSE, VERSION, host/inkvault_app, host/inkvault_agent,
# host/tools/{ai_setup.sh,llm_server.sh}, host/demo_vault.json (synthetic), demo/ (demo sites). No tests, caches,
# models, logs or machine-specific tools; the build refuses if a home path, a private key or a real-looking card
# number shows up in the package. Needs only bash, coreutils, tar, gzip, sha256sum, python3 (no rsync).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="${VERSION:-$(sed -n 's/^__version__ = "\(.*\)"/\1/p' "$ROOT/host/inkvault_app/__init__.py")}"
NAME="inkvault-host-$VERSION"
DIST="$ROOT/release/dist"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
PKG="$STAGE/$NAME"

for t in tar gzip sha256sum python3; do
    command -v "$t" >/dev/null || { echo "build: $t is needed" >&2; exit 1; }
done
copy_tree() {   # copy_tree <dir under ROOT> <dest parent>: without tests, caches and bytecode (tar, no rsync)
    tar -C "$ROOT" --exclude='__pycache__' --exclude='*.pyc' --exclude='tests' -cf - "$1" | tar -C "$2" -xf -
}
mkdir -p "$PKG/docs" "$DIST"
cp "$ROOT/release/install.sh" "$ROOT/LICENSE" "$ROOT/CHANGELOG.md" "$PKG/"
cp "$ROOT/docs/INSTALL.md" "$ROOT/docs/USER_GUIDE.md" "$PKG/docs/"
{   # README.md: the project README; images and other repository paths point to GitHub
    printf '<!-- InkVault desktop app %s. Project, source and firmware: https://github.com/xdexad/ink-vault -->\n\n' "$VERSION"
    sed -e 's#\(src\|srcset\)="\(design\|media\)/#\1="https://github.com/xdexad/ink-vault/raw/main/\2/#g' \
        -e 's#](design/#](https://github.com/xdexad/ink-vault/raw/main/design/#g' "$ROOT/README.md"
} > "$PKG/README.md"
printf '%s\n' "$VERSION" > "$PKG/VERSION"
mkdir -p "$PKG/host/tools"
copy_tree host/inkvault_app "$STAGE/$NAME"
copy_tree host/inkvault_agent "$STAGE/$NAME"
cp "$ROOT/host/tools/ai_setup.sh" "$ROOT/host/tools/llm_server.sh" "$PKG/host/tools/"
cp "$ROOT/host/demo_vault.json" "$PKG/host/"
copy_tree demo "$STAGE/$NAME"
chmod 755 "$PKG/install.sh" "$PKG/host/tools/"*.sh

# privacy / safety gate: nothing of this machine, no keys, only the published test card numbers
if grep -rIl -e "$HOME" -e "/home/$(id -un)\b" "$PKG" ; then          # this machine's home / user name
    echo "build: a home path is in the files above — not packaging" >&2; exit 1
fi
if grep -rIl -e "BEGIN [A-Z ]*PRIVATE KEY" "$PKG"; then
    echo "build: a private key is in the files above — not packaging" >&2; exit 1
fi
if [ -f "$ROOT/host/tests/security/check_no_pan.py" ]; then      # card-number scan of the repository files
    python3 -I "$ROOT/host/tests/security/check_no_pan.py" >/dev/null || { echo "build: card-number scan failed" >&2; exit 1; }
fi
python3 -m compileall -q "$PKG/host" "$PKG/demo" >/dev/null
find "$PKG" -name '__pycache__' -prune -exec rm -rf {} +

DIRTY="$(git -C "$ROOT" status --porcelain -- host/inkvault_app host/inkvault_agent host/tools demo docs release \
         2>/dev/null | grep -v '^!!' | head -5 || true)"
if [ -n "$DIRTY" ]; then
    echo "build: WARNING — packaged from a working tree with uncommitted changes (rebuild after the commit):" >&2
    printf '%s\n' "$DIRTY" | sed 's/^/  /' >&2
fi
tar -C "$STAGE" --owner=0 --group=0 --numeric-owner --mtime='2026-11-29 00:00:00' --sort=name \
    -czf "$DIST/$NAME.tar.gz" "$NAME"
(cd "$DIST" && sha256sum "$NAME.tar.gz" > "$NAME.tar.gz.sha256")
echo "$DIST/$NAME.tar.gz ($(du -h "$DIST/$NAME.tar.gz" | cut -f1))"
cat "$DIST/$NAME.tar.gz.sha256"
