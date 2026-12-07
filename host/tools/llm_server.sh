#!/usr/bin/env bash
# llama-server for the host agent, on 127.0.0.1 only (runs on the uConsole).
#
#   llm_server.sh start [1.7b|0.6b]   start (default 1.7b) on 127.0.0.1:${PORT:-8081}
#   llm_server.sh stop | status | log
#   llm_server.sh start-vlm | stop-vlm      SmolVLM-500M + mmproj on 127.0.0.1:${VLM_PORT:-8082}
#
# The agent finds it through INKVAULT_LLM_URL (default http://127.0.0.1:8081).
set -euo pipefail

AI_DIR="${INKVAULT_AI_DIR:-$HOME/inkvault-ai}"
BIN="$AI_DIR/llama.cpp/build/bin/llama-server"
PORT="${PORT:-8081}"
PIDF=/tmp/inkvault-llm.pid
LOG=/tmp/inkvault-llm.log
# Demo-safe defaults (the uConsole froze with 1.7B + Firefox + the app at ~8 GB and a 512 MB SD swap):
# 3 threads leave a core for the desktop; a 1024-token context is enough (prompt ~600 tokens) and
# halves the KV cache; smaller batches shrink the compute buffers.
THREADS="${THREADS:-3}"
CTX="${CTX:-1024}"
BATCH="${BATCH:-512}"
UBATCH="${UBATCH:-256}"

model_path() {
    case "${1:-1.7b}" in
    1.7b) echo "$AI_DIR/models/Qwen3-1.7B-Q4_K_M.gguf" ;;
    0.6b) echo "$AI_DIR/models/Qwen3-0.6B-Q8_0.gguf" ;;
    *) echo "unknown model $1 (1.7b|0.6b)" >&2; exit 2 ;;
    esac
}

running() { [ -f "$PIDF" ] && kill -0 "$(cat "$PIDF")" 2>/dev/null; }

VLM_PORT="${VLM_PORT:-8082}"
VLM_PIDF=/tmp/inkvault-vlm.pid
VLM_LOG=/tmp/inkvault-vlm.log

case "${1:-status}" in
start-vlm)
    m="$AI_DIR/models/SmolVLM-500M-Instruct-Q8_0.gguf"
    mp="$AI_DIR/models/mmproj-SmolVLM-500M-Instruct-Q8_0.gguf"
    [ -x "$BIN" ] || { echo "llama-server not built" >&2; exit 1; }
    [ -f "$m" ] && [ -f "$mp" ] || { echo "SmolVLM model or mmproj missing (ai_setup.sh models)" >&2; exit 1; }
    if [ -f "$VLM_PIDF" ] && kill -0 "$(cat "$VLM_PIDF")" 2>/dev/null; then kill "$(cat "$VLM_PIDF")"; sleep 1; fi
    setsid nohup "$BIN" -m "$m" --mmproj "$mp" --host 127.0.0.1 --port "$VLM_PORT" -c 2048 -t "$THREADS" \
        -b "$BATCH" -ub "$UBATCH" --no-webui -np 1 </dev/null >"$VLM_LOG" 2>&1 &
    echo $! >"$VLM_PIDF"
    for _ in $(seq 1 120); do
        curl -sf "http://127.0.0.1:$VLM_PORT/health" >/dev/null && { echo "SmolVLM ready on 127.0.0.1:$VLM_PORT"; exit 0; }
        kill -0 "$(cat "$VLM_PIDF")" 2>/dev/null || { echo "vlm server exited:" >&2; tail -n 20 "$VLM_LOG" >&2; exit 1; }
        sleep 0.5
    done
    echo "vlm server not ready after 60 s" >&2; exit 1
    ;;
stop-vlm)
    if [ -f "$VLM_PIDF" ] && kill -0 "$(cat "$VLM_PIDF")" 2>/dev/null; then kill "$(cat "$VLM_PIDF")"; echo stopped; else echo "not running"; fi
    rm -f "$VLM_PIDF" ;;
start)
    m="$(model_path "${2:-1.7b}")"
    [ -x "$BIN" ] || { echo "llama-server not built: host/tools/ai_setup.sh llama-build" >&2; exit 1; }
    [ -f "$m" ] || { echo "model missing: $m (host/tools/ai_setup.sh models)" >&2; exit 1; }
    if running; then kill "$(cat "$PIDF")"; sleep 1; fi
    # Small context: prompts are ~600 tokens. --jinja for the chat template (enable_thinking off).
    setsid nohup "$BIN" -m "$m" --host 127.0.0.1 --port "$PORT" -c "$CTX" -t "$THREADS" \
        -b "$BATCH" -ub "$UBATCH" --jinja --no-webui -np 1 </dev/null >"$LOG" 2>&1 &
    echo $! >"$PIDF"
    for _ in $(seq 1 120); do
        if curl -sf "http://127.0.0.1:$PORT/health" >/dev/null; then
            echo "llama-server ${2:-1.7b} ready on 127.0.0.1:$PORT (pid $(cat "$PIDF"))"
            exit 0
        fi
        running || { echo "llama-server exited:" >&2; tail -n 20 "$LOG" >&2; exit 1; }
        sleep 0.5
    done
    echo "llama-server not ready after 60 s" >&2; exit 1
    ;;
stop) if running; then kill "$(cat "$PIDF")"; echo stopped; else echo "not running"; fi; rm -f "$PIDF" ;;
status)
    if running; then echo "running, pid $(cat "$PIDF")"; ps -o rss=,args= -p "$(cat "$PIDF")" | \
        awk '{printf "RSS %.0f MB  %s %s %s\n", $1/1024, $2, $3, $4}'; else echo "not running"; fi
    ;;
log) tail -n 40 "$LOG" ;;
*) sed -n '2,8p' "$0"; exit 2 ;;
esac
