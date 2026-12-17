#!/bin/sh
# Run backends/wasm in headless Chrome against local mocks, no network:
# a local Wisp proxy (wisp-js-server, loopback allowed, also serving the
# pages), tests/cli/mock_auth.py (login API, password + 2FA mode) and
# tests/cli/mock_gw_server (gateway). Checks the backend (test.html) and the
# demo page end to end (login, VM lookup, connect, send, streamed reply).
#   make wasm-check LIBCURL_JS=... WISP_JS=... PLAYWRIGHT_CORE=... [CHROME=...]
# LIBCURL_JS       directory with libcurl.mjs + libcurl.wasm (npm libcurl.js)
# WISP_JS          the @mercuryworkshop/wisp-js package directory
# PLAYWRIGHT_CORE  the playwright-core package directory
# CHROME           Chrome/Chromium binary (default: Google Chrome.app)
# MUSE_WASM_NET=1  also run read-only checks against the real hosts with
#                  placeholder credentials (needs network)
# Skips (exit 0) when node, python3 or one of the above is missing.
set -u
skip() { echo "skip: $1"; exit 0; }
CHROME=${CHROME:-"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"}
for v in LIBCURL_JS WISP_JS PLAYWRIGHT_CORE; do
    eval "x=\${$v:-}"
    [ -n "$x" ] || skip "$v not set"
done
[ -f "$LIBCURL_JS/libcurl.mjs" ] || skip "no libcurl.mjs in $LIBCURL_JS"
[ -f "$WISP_JS/src/bin/server_cli.mjs" ] || skip "no wisp-js server in $WISP_JS"
[ -x "$CHROME" ] || skip "no Chrome at $CHROME"
command -v node >/dev/null || skip "node not found"
command -v python3 >/dev/null || skip "python3 not found"
export CHROME PLAYWRIGHT_CORE

D=$(mktemp -d "${TMPDIR:-/tmp}/muse-wasm.XXXXXX")
PIDS=
cleanup() {
    for p in $PIDS; do kill $p 2>/dev/null; wait $p 2>/dev/null; done
    rm -rf "$D"
}
trap cleanup EXIT
port=$((30000 + $$ % 20000))
wisp_port=$port
auth_port=$((port + 1))
gw_port=$((port + 2))
gw2_port=$((port + 3))
closed_port=$((port + 4))

# static site: demo + tests + libcurl.js (never copied into the repo)
mkdir -p "$D/www/vendor"
cp examples/wasm/index.html examples/wasm/demo.mjs examples/wasm/muse_demo.mjs \
   examples/wasm/muse_demo.wasm tests/wasm/test.html tests/wasm/test.mjs \
   tests/wasm/test_wasm.mjs tests/wasm/test_wasm.wasm "$D/www/" || exit 1
cp "$LIBCURL_JS/libcurl.mjs" "$LIBCURL_JS/libcurl.wasm" "$D/www/vendor/" || exit 1

node "$WISP_JS/src/bin/server_cli.mjs" -H 127.0.0.1 -P "$wisp_port" \
    -S "$D/www" -L WARN -O '{"allow_loopback_ips":true}' >"$D/wisp.log" 2>&1 &
PIDS="$PIDS $!"
python3 tests/cli/mock_auth.py "$auth_port" "$D/auth.log" password &
PIDS="$PIDS $!"
./tests/cli/mock_gw_server "$gw_port" 2>"$D/gw.log" &
PIDS="$PIDS $!"
./tests/cli/mock_gw_server "$gw2_port" 2>"$D/gw2.log" &
PIDS="$PIDS $!"
sleep 1

node tests/wasm/driver.mjs "http://127.0.0.1:$wisp_port" \
    "ws://127.0.0.1:$wisp_port/" "$auth_port" "$gw_port" "$gw2_port" \
    "$closed_port" ${MUSE_WASM_NET:+net}
rc=$?

# what reached the mocks
if grep -q "envelope ok, password matches" "$D/auth.log"; then
    echo "ok   mock auth: #PWD_BROWSER:5 envelope decrypted, password matched"
else echo "FAIL mock auth envelope"; cat "$D/auth.log"; rc=1; fi
if grep -q 'mock: chat body .*hello from the browser' "$D/gw2.log"; then
    echo "ok   mock gateway: chat message arrived over Noise"
else echo "FAIL mock gateway chat"; cat "$D/gw2.log"; rc=1; fi
if [ $rc != 0 ]; then
    echo "--- wisp log ---"; cat "$D/wisp.log"
    echo "--- mock auth log (fixture values only) ---"; cat "$D/auth.log"
fi
[ $rc = 0 ] && echo "all wasm checks passed"
exit $rc
