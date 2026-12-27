#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

CALCIT_BIN="${CALCIT_BIN:-calcit}"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/calcit-web-check.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "==> 1. Canonical Snapshot formatting & strict static checks"
BEFORE_FMT_HASH="$(python3 -c 'import hashlib; print(hashlib.sha256(open("calcit.cirru","rb").read()).hexdigest())')"
"$CALCIT_BIN" calcit.cirru edit format
AFTER_FMT_HASH="$(python3 -c 'import hashlib; print(hashlib.sha256(open("calcit.cirru","rb").read()).hexdigest())')"
if [[ "$BEFORE_FMT_HASH" != "$AFTER_FMT_HASH" ]]; then
  echo "error: calcit.cirru was not in canonical format (run 'calcit calcit.cirru edit format')" >&2
  exit 1
fi

"$CALCIT_BIN" calcit.cirru --check-only --all-defs --include-tests --deny-migration-warnings --summary-only
"$CALCIT_BIN" --entry http-demo calcit.cirru --check-only

COVERAGE_JSON="$("$CALCIT_BIN" calcit.cirru analyze weak-types --only coverage --summary-only --format json)"
echo "$COVERAGE_JSON"
python3 -c '
import json, sys
doc = json.loads(sys.argv[1])
levels = doc["data"]["summary"]["levels"]
assert levels["partial"] == 0 and levels["none"] == 0 and levels["full"] > 0, levels
' "$COVERAGE_JSON"
echo "Verified 100% full static type coverage"

"$CALCIT_BIN" calcit.cirru analyze weak-types --only schema-dynamic,unresolved-type-slot,code-dynamic --summary-only

echo "==> 2. Pure definition-attached tests & Markdown documentation check"
"$CALCIT_BIN" calcit.cirru test --tag pure --require-match
"$CALCIT_BIN" calcit.cirru docs check-md README.md --dep ./ --failures-only

echo "==> 3. Compile & execute WASI 0.3 command test suite (auto-composed with calcit.std 0.8.0)"
"$CALCIT_BIN" calcit.cirru wasi -o "$TMP_DIR/calcit-web-test.wasm"
if command -v wasm-tools >/dev/null 2>&1; then
  wasm-tools validate --features all "$TMP_DIR/calcit-web-test.wasm"
fi
if command -v wasmtime >/dev/null 2>&1; then
  wasmtime run \
    -S p3 \
    -W component-model-more-async-builtins=y \
    -W component-model-async-stackful=y \
    "$TMP_DIR/calcit-web-test.wasm"
else
  echo "Skip wasmtime execution (wasmtime not found in PATH)"
fi

echo "==> 4. Compile & validate WASI 0.2 HTTP component (--entry http-demo --world http)"
"$CALCIT_BIN" calcit.cirru wasi --entry http-demo --world http -o "$TMP_DIR/calcit-web-demo-http.wasm"
if command -v wasm-tools >/dev/null 2>&1; then
  wasm-tools validate --features all "$TMP_DIR/calcit-web-demo-http.wasm"
  WIT_SUMMARY="$(wasm-tools component wit "$TMP_DIR/calcit-web-demo-http.wasm")"
  if [[ "$WIT_SUMMARY" != *"export wasi:http/incoming-handler@0.2.12;"* ]]; then
    echo "error: HTTP component missing export wasi:http/incoming-handler@0.2.12" >&2
    echo "$WIT_SUMMARY" >&2
    exit 1
  fi
  if [[ "$WIT_SUMMARY" == *"import calcit:std-crypto/ops@0.1.0;"* ]]; then
    echo "error: HTTP component left calcit:std-crypto/ops@0.1.0 unsatisfied" >&2
    echo "$WIT_SUMMARY" >&2
    exit 1
  fi
  echo "Validated composed WASI 0.2 HTTP component (zero unsatisfied custom imports)"
fi

if command -v wasmtime >/dev/null 2>&1; then
  echo "==> 4b. Execute live Wasmtime HTTP, ETag 304, Multipart binary upload & SSE streaming smoke test"
  python3 -c 'import sys; open(sys.argv[1],"wb").write(b"\x89PNG\x00\xff")' "$TMP_DIR/sample.png"
  WT_PORT="${CALCIT_WEB_WASMTIME_PORT:-18792}"
  wasmtime serve --addr "127.0.0.1:$WT_PORT" "$TMP_DIR/calcit-web-demo-http.wasm" >"$TMP_DIR/wasmtime-serve.log" 2>&1 &
  WT_PID=$!
  cleanup_wasmtime() {
    kill "$WT_PID" >/dev/null 2>&1 || true
    wait "$WT_PID" >/dev/null 2>&1 || true
  }

  WT_READY=0
  for _ in $(seq 1 50); do
    if curl -fsS "http://127.0.0.1:$WT_PORT/health" >/dev/null 2>&1; then
      WT_READY=1
      break
    fi
    sleep 0.1
  done
  if [[ "$WT_READY" != "1" ]]; then
    cat "$TMP_DIR/wasmtime-serve.log" >&2 || true
    cleanup_wasmtime
    echo "error: wasmtime serve failed to become ready" >&2
    exit 1
  fi

  WT_304="$(curl -sS -o /dev/null -w "%{http_code}" -H 'If-None-Match: "health-v1"' "http://127.0.0.1:$WT_PORT/health")"
  [[ "$WT_304" == "304" ]]

  WT_UPLOAD_OUT="$(curl -fsS -X POST \
    -F "title=你好 Multipart" \
    -F "file=@$TMP_DIR/sample.png;type=image/png;filename=sample.png" \
    "http://127.0.0.1:$WT_PORT/api/upload")"
  python3 -c '
import json, sys
doc = json.loads(sys.argv[1])
assert doc["ok"] is True, doc
assert doc["part_count"] == 2, doc
assert doc["title"] == "你好 Multipart", doc
f0 = doc["files"][0]
assert f0["filename"] == "sample.png", f0
assert f0["detected_mime"] == "image/png", f0
assert f0["byte_len"] == 6, f0
assert f0["hex"] == "89504e4700ff", f0
' "$WT_UPLOAD_OUT"

  WT_UPLOAD_415="$(curl -sS -o /dev/null -w "%{http_code}" -X POST -H "Content-Type: application/json" -d '{}' "http://127.0.0.1:$WT_PORT/api/upload")"
  [[ "$WT_UPLOAD_415" == "415" ]]

  WT_SSE_HDRS="$TMP_DIR/wt-sse.hdrs"
  WT_SSE_BODY="$(curl -fsS -N -D "$WT_SSE_HDRS" "http://127.0.0.1:$WT_PORT/api/events?topic=wasmtime")"
  grep -iq '^content-type: text/event-stream; charset=utf-8' "$WT_SSE_HDRS"
  grep -iq '^cache-control: no-cache, no-transform' "$WT_SSE_HDRS"
  [[ "$WT_SSE_BODY" == *"event: connected"* ]]
  [[ "$WT_SSE_BODY" == *"id: evt-1"* ]]
  [[ "$WT_SSE_BODY" == *"retry: 3000"* ]]
  [[ "$WT_SSE_BODY" == *"event: message"* ]]
  [[ "$WT_SSE_BODY" == *"id: evt-2"* ]]
  [[ "$WT_SSE_BODY" == *'"topic":"wasmtime"'* ]]

  cleanup_wasmtime
  echo "Live Wasmtime HTTP, ETag 304, Multipart binary upload & SSE streaming smoke test passed!"
fi

HOST_DYLIB="${CALCIT_WASI_HOST_DYLIB:-}"
if [[ -z "$HOST_DYLIB" ]]; then
  for candidate in \
    "$ROOT_DIR/.calcit/modules/calcit_wasmtime/dylibs/libcalcit_wasmtime.dylib" \
    "$ROOT_DIR/.calcit/modules/calcit_wasmtime/dylibs/libcalcit_wasmtime.so" \
    "$ROOT_DIR/../calcit_wasmtime/dylibs/libcalcit_wasmtime.dylib" \
    "$ROOT_DIR/../calcit_wasmtime/dylibs/libcalcit_wasmtime.so" \
    "$HOME/.config/calcit/modules/calcit_wasmtime/dylibs/libcalcit_wasmtime.dylib" \
    "$HOME/.config/calcit/modules/calcit_wasmtime/dylibs/libcalcit_wasmtime.so"; do
    if [[ -f "$candidate" ]]; then
      HOST_DYLIB="$candidate"
      break
    fi
  done
fi

if [[ -n "$HOST_DYLIB" && -f "$HOST_DYLIB" ]]; then
  echo "==> 5. Execute Native calcit_wasmtime auto-bridge regression ($HOST_DYLIB)"
  "$CALCIT_BIN" calcit.cirru test --require-match
  "$CALCIT_BIN" calcit.cirru
else
  echo "==> 5. Skip Native calcit_wasmtime bridge (install calcit_wasmtime or set CALCIT_WASI_HOST_DYLIB to enable)"
fi

SPIN_BIN="${SPIN_BIN:-}"
if [[ -z "$SPIN_BIN" ]]; then
  if command -v spin >/dev/null 2>&1; then
    SPIN_BIN="$(command -v spin)"
  elif [[ -x "$HOME/.local/bin/spin" ]]; then
    SPIN_BIN="$HOME/.local/bin/spin"
  fi
fi

if [[ -n "$SPIN_BIN" && -x "$SPIN_BIN" ]]; then
  echo "==> 6. Execute live Spin HTTP, ETag 304, Multipart binary upload & SSE streaming smoke test ($SPIN_BIN)"
  python3 -c 'import sys; open(sys.argv[1],"wb").write(b"\x89PNG\x00\xff")' "$TMP_DIR/sample.png"
  cat <<EOF > "$TMP_DIR/spin.toml"
spin_manifest_version = 2

[application]
name = "calcit-web-demo"
version = "0.5.0"

[[trigger.http]]
route = "/..."
component = "web"

[component.web]
source = "calcit-web-demo-http.wasm"
EOF

  PORT="${CALCIT_WEB_SPIN_PORT:-18793}"
  "$SPIN_BIN" up --from "$TMP_DIR/spin.toml" --listen "127.0.0.1:$PORT" --state-dir "$TMP_DIR/.spin" >"$TMP_DIR/spin.log" 2>&1 &
  SPIN_PID=$!
  cleanup_spin() {
    kill "$SPIN_PID" >/dev/null 2>&1 || true
    wait "$SPIN_PID" >/dev/null 2>&1 || true
  }

  READY=0
  for _ in $(seq 1 50); do
    if curl -fsS "http://127.0.0.1:$PORT/health" >/dev/null 2>&1; then
      READY=1
      break
    fi
    sleep 0.1
  done
  if [[ "$READY" != "1" ]]; then
    cat "$TMP_DIR/spin.log" >&2 || true
    cleanup_spin
    echo "error: Spin HTTP server failed to become ready" >&2
    exit 1
  fi

  HEALTH_OUT="$(curl -fsS "http://127.0.0.1:$PORT/health")"
  [[ "$HEALTH_OUT" == *'"healthy"'* ]]
  SPIN_304="$(curl -sS -o /dev/null -w "%{http_code}" -H 'If-None-Match: "health-v1"' "http://127.0.0.1:$PORT/health")"
  [[ "$SPIN_304" == "304" ]]

  SPIN_UPLOAD_OUT="$(curl -fsS -X POST \
    -F "title=你好 Spin Multipart" \
    -F "file=@$TMP_DIR/sample.png;type=image/png;filename=sample.png" \
    "http://127.0.0.1:$PORT/api/upload")"
  python3 -c '
import json, sys
doc = json.loads(sys.argv[1])
assert doc["ok"] is True, doc
assert doc["part_count"] == 2, doc
assert doc["title"] == "你好 Spin Multipart", doc
f0 = doc["files"][0]
assert f0["filename"] == "sample.png", f0
assert f0["detected_mime"] == "image/png", f0
assert f0["byte_len"] == 6, f0
assert f0["hex"] == "89504e4700ff", f0
' "$SPIN_UPLOAD_OUT"

  SPIN_SSE_HDRS="$TMP_DIR/spin-sse.hdrs"
  SPIN_SSE_BODY="$(curl -fsS -N -D "$SPIN_SSE_HDRS" "http://127.0.0.1:$PORT/api/events?topic=spin")"
  grep -iq '^content-type: text/event-stream; charset=utf-8' "$SPIN_SSE_HDRS"
  grep -iq '^cache-control: no-cache, no-transform' "$SPIN_SSE_HDRS"
  [[ "$SPIN_SSE_BODY" == *"event: connected"* ]]
  [[ "$SPIN_SSE_BODY" == *"id: evt-1"* ]]
  [[ "$SPIN_SSE_BODY" == *"retry: 3000"* ]]
  [[ "$SPIN_SSE_BODY" == *"event: message"* ]]
  [[ "$SPIN_SSE_BODY" == *"id: evt-2"* ]]
  [[ "$SPIN_SSE_BODY" == *'"topic":"spin"'* ]]

  LOGIN_HDRS="$TMP_DIR/login.hdrs"
  LOGIN_OUT="$(curl -fsS -D "$LOGIN_HDRS" -X POST -H "Content-Type: application/json" \
    -d '{"username":"admin","password":"correct-horse-battery-staple"}' \
    "http://127.0.0.1:$PORT/auth/login")"
  TOKEN="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["token"])' "$LOGIN_OUT")"
  COOKIE_PAIR="$(python3 -c '
import sys
for line in open(sys.argv[1]):
    if line.lower().startswith("set-cookie:"):
        print(line.split(":", 1)[1].strip().split(";", 1)[0])
        break
' "$LOGIN_HDRS")"

  ME_JWT="$(curl -fsS -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:$PORT/api/me")"
  [[ "$ME_JWT" == *'"subject":"admin"'* ]]
  ME_COOKIE="$(curl -fsS -H "Cookie: $COOKIE_PAIR" "http://127.0.0.1:$PORT/api/me")"
  [[ "$ME_COOKIE" == *'"subject":"admin"'* ]]

  CRON_401="$(curl -sS -o /dev/null -w "%{http_code}" -X POST "http://127.0.0.1:$PORT/_internal/cron/tick")"
  [[ "$CRON_401" == "401" ]]
  CRON_200="$(curl -fsS -X POST -H "X-Cron-Secret: spin-demo-cron-secret-2026" "http://127.0.0.1:$PORT/_internal/cron/tick")"
  [[ "$CRON_200" == *'"cron-tick"'* ]]

  cleanup_spin
  echo "Live Spin HTTP, ETag 304, Multipart binary upload & SSE streaming smoke test passed!"
else
  echo "==> 6. Skip live Spin smoke test (spin not installed)"
fi

echo "==> All calcit.web checks passed!"
