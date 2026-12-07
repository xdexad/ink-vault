#!/usr/bin/env bash
# Local AI runtime for the host agent: llama.cpp + GGUF models, CPU only, offline at run time.
# Runs ON the machine that hosts the agent (the uConsole); from the laptop:
#     host/tools/uconsole.sh shell host/tools/ai_setup.sh models
#
#   ai_setup.sh models        download the GGUF models, verify sha256 (resumable)
#   ai_setup.sh llama-src     fetch the llama.cpp source tarball of the pinned tag
#   ai_setup.sh llama-build   build llama-server (CMake, native CPU flags, no curl)
#   ai_setup.sh check         show what is installed
#
# Everything goes to $INKVAULT_AI_DIR (default ~/inkvault-ai), outside the synced
# repository tree, so a sync with --delete can never remove it.
# Licences: llama.cpp MIT; Qwen3-1.7B, Qwen3-0.6B, SmolVLM-500M-Instruct Apache-2.0.
set -euo pipefail

AI_DIR="${INKVAULT_AI_DIR:-$HOME/inkvault-ai}"
MODELS="$AI_DIR/models"
LLAMA="$AI_DIR/llama.cpp"
LLAMA_TAG="b12823"
LLAMA_COMMIT="3ab385146cad1a374dadc40e042dcc50edceb046"

# repo  file  size  sha256
MODEL_LIST="
unsloth/Qwen3-1.7B-GGUF Qwen3-1.7B-Q4_K_M.gguf 1107409472 b139949c5bd74937ad8ed8c8cf3d9ffb1e99c866c823204dc42c0d91fa181897
Qwen/Qwen3-0.6B-GGUF Qwen3-0.6B-Q8_0.gguf 639446688 9465e63a22add5354d9bb4b99e90117043c7124007664907259bd16d043bb031
ggml-org/SmolVLM-500M-Instruct-GGUF SmolVLM-500M-Instruct-Q8_0.gguf 436806912 9d4612de6a42214499e301494a3ecc2be0abdd9de44e663bda63f1152fad1bf4
ggml-org/SmolVLM-500M-Instruct-GGUF mmproj-SmolVLM-500M-Instruct-Q8_0.gguf 108783360 d1eb8b6b23979205fdf63703ed10f788131a3f812c7b1f72e0119d5d81295150
"

models() {
    mkdir -p "$MODELS"
    exec 9>"$MODELS/.lock"
    flock -n 9 || { echo "another download is running" >&2; exit 1; }
    echo "$MODEL_LIST" | while read -r repo file size sha; do
        [ -n "$repo" ] || continue
        local dst="$MODELS/$file"
        if [ -f "$dst" ] && [ "$(stat -c %s "$dst")" = "$size" ] && echo "$sha  $dst" | sha256sum -c --quiet 2>/dev/null; then
            echo "ok        $file"
            continue
        fi
        echo "download  $file ($((size / 1000000)) MB) from $repo"
        curl -fL --retry 5 --retry-delay 5 -C - -o "$dst.part" \
            "https://huggingface.co/$repo/resolve/main/$file?download=true"
        echo "$sha  $dst.part" | sha256sum -c --quiet || { echo "sha256 mismatch: $file" >&2; exit 1; }
        mv "$dst.part" "$dst"
        echo "verified  $file"
    done
}

llama_src() {
    # A source tarball over HTTPS (resumable): git clone over a slow link failed on the uConsole.
    if [ -f "$LLAMA/CMakeLists.txt" ] && [ "$(cat "$LLAMA/.inkvault-tag" 2>/dev/null)" = "$LLAMA_TAG" ]; then
        echo "llama.cpp $LLAMA_TAG already in $LLAMA"
        return
    fi
    mkdir -p "$AI_DIR/src"
    local tgz="$AI_DIR/src/llama.cpp-$LLAMA_TAG.tar.gz"
    curl -fL --retry 5 --retry-delay 5 -C - -o "$tgz.part" \
        "https://github.com/ggml-org/llama.cpp/archive/refs/tags/$LLAMA_TAG.tar.gz"
    mv "$tgz.part" "$tgz"
    sha256sum "$tgz"
    rm -rf "$LLAMA.tmp" && mkdir -p "$LLAMA.tmp"
    tar -xzf "$tgz" -C "$LLAMA.tmp" --strip-components=1 --no-same-owner
    rm -rf "$LLAMA" && mv "$LLAMA.tmp" "$LLAMA"
    echo "$LLAMA_TAG" >"$LLAMA/.inkvault-tag"
    echo "llama.cpp $LLAMA_TAG (commit $LLAMA_COMMIT) in $LLAMA"
}

llama_build() {
    command -v cmake >/dev/null || { echo "cmake missing: sudo apt install cmake" >&2; exit 1; }
    cmake -S "$LLAMA" -B "$LLAMA/build" -DCMAKE_BUILD_TYPE=Release -DGGML_NATIVE=ON \
        -DLLAMA_CURL=OFF -DLLAMA_BUILD_TESTS=OFF -DLLAMA_BUILD_EXAMPLES=OFF -DLLAMA_BUILD_SERVER=ON
    cmake --build "$LLAMA/build" -j"$(nproc)" --target llama-server llama-bench llama-mtmd-cli
    "$LLAMA/build/bin/llama-server" --version 2>&1 | tail -n 2
}

check() {
    echo "AI dir: $AI_DIR"
    ls -la "$MODELS" 2>/dev/null || echo "no models yet"
    [ -x "$LLAMA/build/bin/llama-server" ] && "$LLAMA/build/bin/llama-server" --version 2>&1 | tail -n 2 \
        || echo "llama-server not built"
}

case "${1:-}" in
models) models ;;
llama-src) llama_src ;;
llama-build) llama_build ;;
check) check ;;
*) sed -n '2,13p' "$0"; exit 2 ;;
esac
