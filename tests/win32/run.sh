#!/bin/sh
# Cross-build backends/win32 with mingw-w64 and run tests/win32/test_win32
# under Wine (WINE=... or a Wine found on PATH / in CrossOver). Uses a
# throwaway Wine prefix and throwaway certificates; no network beyond
# 127.0.0.1. Needs openssl (test TLS server) and the mock gateway.
#   sh tests/win32/run.sh [x86_64|i686]
set -u
ARCH=${1:-x86_64}
CC=$ARCH-w64-mingw32-gcc
D=$(mktemp -d "${TMPDIR:-/tmp}/muse-win32.XXXXXX")
PIDS=
trap 'for p in $PIDS; do kill $p 2>/dev/null; done; rm -rf "$D"' EXIT
fail=0
port=$((30000 + $$ % 20000))

command -v "$CC" >/dev/null || { echo "skip: $CC not found"; exit 0; }

if [ -z "${WINE:-}" ]; then
    CX="/Applications/CrossOver Preview.app/Contents/SharedSupport/CrossOver"
    [ -d "$CX" ] || CX="/Applications/CrossOver.app/Contents/SharedSupport/CrossOver"
    if command -v wine >/dev/null; then
        WINE=wine
    elif [ -x "$CX/lib/wine/aarch64-unix/wine.app/Contents/MacOS/wine" ]; then
        WINE="$CX/lib/wine/aarch64-unix/wine.app/Contents/MacOS/wine"
        WINESERVER="$CX/bin/wineserver-arm64"
        export WINESERVER
    else
        WINE=
    fi
fi
WINEPREFIX="$D/prefix"
WINEDEBUG=-all
export WINEPREFIX WINEDEBUG

# core + backend + test, all C89 -pedantic -Werror
B="$D/build"
mkdir -p "$B"
for f in src/core/*.c; do
    $CC -std=c89 -pedantic -Wall -Wextra -Werror -O2 -Iinclude -c "$f" \
        -o "$B/$(basename "$f" .c).o" || exit 1
done
$CC -std=c89 -pedantic -Wall -Wextra -Werror -O2 -Iinclude -Ibackends/win32 \
    -o "$B/test_win32.exe" tests/win32/test_win32.c \
    backends/win32/muse_win32.c "$B"/*.o \
    -lws2_32 -lsecur32 -lcrypt32 -ladvapi32 || exit 1
echo "ok   $ARCH build (C89, -Werror)"

if [ -z "$WINE" ]; then
    echo "skip: no Wine; built $B/test_win32.exe only"
    exit 0
fi
run() { "$WINE" "$B/test_win32.exe" "$@" 2>/dev/null | tr -d '\r'; }

run >"$D/out"
if grep -q "all win32 tests passed" "$D/out"; then ok=1; else ok=0; fi
[ $ok = 1 ] && echo "ok   platform (random, clock)" || { echo "FAIL platform"; cat "$D/out"; fail=1; }

# throwaway CA + server certificate for "localhost"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout "$D/ca.key" -out "$D/ca.pem" -days 2 -subj "/CN=muse test CA" \
    -addext basicConstraints=critical,CA:TRUE \
    -addext keyUsage=critical,keyCertSign,cRLSign 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout "$D/srv.key" -out "$D/srv.csr" -subj "/CN=localhost" 2>/dev/null
printf 'subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n' >"$D/ext"
openssl x509 -req -in "$D/srv.csr" -CA "$D/ca.pem" -CAkey "$D/ca.key" \
    -CAcreateserial -out "$D/srv.pem" -days 2 -extfile "$D/ext" 2>/dev/null
# an unrelated CA, for the negative case
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout "$D/o.key" -out "$D/other.pem" -days 2 -subj "/CN=other CA" \
    -addext basicConstraints=critical,CA:TRUE 2>/dev/null

tls_case() { # tls_case NAME TLSFLAG CA [bad [HOST]]
    port=$((port + 1))
    openssl s_server -quiet -rev -accept "$port" -naccept 1 $2 \
        -cert "$D/srv.pem" -key "$D/srv.key" >/dev/null 2>&1 &
    PIDS="$PIDS $!"
    sleep 0.5
    run tls "${5:-localhost}" "$port" "$(winepath "$3")" ${4:-} >"$D/out"
    why=$(sed -n 's/^ *(refused: \(.*\))$/ [\1]/p' "$D/out")
    if grep -q "all win32 tests passed" "$D/out"; then echo "ok   $1$why"
    else echo "FAIL $1"; cat "$D/out"; fail=1; fi
}
winepath() { echo "Z:$1" | tr / '\\'; }

tls_case "TLS 1.2 echo, chain to the configured CA" -tls1_2 "$D/ca.pem"
tls_case "TLS 1.3 (or best offered) echo" "" "$D/ca.pem"
tls_case "certificate from another CA refused" -tls1_2 "$D/other.pem" bad
tls_case "host name mismatch refused" -tls1_2 "$D/ca.pem" bad 127.0.0.1

# whole client over the backend: Noise handshake + chat against the mock
if [ -x tests/cli/mock_gw_server ]; then
    port=$((port + 1))
    tests/cli/mock_gw_server "$port" 2>"$D/gw.log" &
    PIDS="$PIDS $!"
    sleep 0.3
    run gw "ws://127.0.0.1:$port/v1/noise" >"$D/out"
    if grep -q "all win32 tests passed" "$D/out" && grep -q "ok   gw: reply streamed" "$D/out"
    then echo "ok   client: Noise + chat via the mock gateway (ws://)"
    else echo "FAIL client via mock gateway"; cat "$D/out" "$D/gw.log"; fail=1; fi

    # the same over TLS: socat terminates TLS in front of the mock
    if command -v socat >/dev/null; then
        port=$((port + 1))
        tests/cli/mock_gw_server "$port" 2>"$D/gw.log" &
        PIDS="$PIDS $!"
        tport=$((port + 1))
        port=$tport
        socat "OPENSSL-LISTEN:$tport,reuseaddr,cert=$D/srv.pem,key=$D/srv.key,verify=0" \
              "TCP:127.0.0.1:$((tport - 1))" 2>/dev/null &
        PIDS="$PIDS $!"
        sleep 0.5
        MUSE_CA_FILE="$(winepath "$D/ca.pem")" WINEDEBUG=-all \
            "$WINE" "$B/test_win32.exe" gw "wss://localhost:$tport/v1/noise" \
            2>/dev/null | tr -d '\r' >"$D/out"
        if grep -q "ok   gw: reply streamed" "$D/out" && ! grep -q FAIL "$D/out"
        then echo "ok   client: Noise + chat via the mock gateway (wss://, Schannel)"
        else echo "FAIL client via mock gateway (wss)"; cat "$D/out"; fail=1; fi
    fi
else
    echo "skip: tests/cli/mock_gw_server not built (make mock-gw)"
fi

[ $fail = 0 ] && echo "all win32 runs passed ($ARCH)"
exit $fail
