#!/bin/sh
# Network runs of tests/bearssl/test_bearssl over real TCP on 127.0.0.1:
# TLS 1.2 echo against openssl s_server, refusal of a foreign CA and of a
# wrong host name, and Noise + chat through the mock gateway behind socat.
# Throwaway certificates; no other network. Run from the repository root
# after "make bearssl-check" has built the test (it calls this script).
set -u
T=tests/bearssl/test_bearssl
D=$(mktemp -d "${TMPDIR:-/tmp}/muse-bearssl.XXXXXX")
PIDS=
trap 'for p in $PIDS; do kill $p 2>/dev/null; done; rm -rf "$D"' EXIT
fail=0
port=$((30000 + $$ % 20000))

[ -x "$T" ] || { echo "FAIL $T not built"; exit 1; }
command -v openssl >/dev/null || { echo "skip: no openssl"; exit 0; }

# throwaway CA + server certificates (EC and RSA) for "localhost"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout "$D/ca.key" -out "$D/ca.pem" -days 2 -subj "/CN=muse test CA" \
    -addext basicConstraints=critical,CA:TRUE \
    -addext keyUsage=critical,keyCertSign,cRLSign 2>/dev/null
printf 'subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n' >"$D/ext"
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout "$D/srv.key" -out "$D/srv.csr" -subj "/CN=localhost" 2>/dev/null
openssl x509 -req -in "$D/srv.csr" -CA "$D/ca.pem" -CAkey "$D/ca.key" \
    -CAcreateserial -out "$D/srv.pem" -days 2 -extfile "$D/ext" 2>/dev/null
openssl req -newkey rsa:2048 -nodes \
    -keyout "$D/rsa.key" -out "$D/rsa.csr" -subj "/CN=localhost" 2>/dev/null
openssl x509 -req -in "$D/rsa.csr" -CA "$D/ca.pem" -CAkey "$D/ca.key" \
    -CAcreateserial -out "$D/rsa.pem" -days 2 -extfile "$D/ext" 2>/dev/null
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout "$D/o.key" -out "$D/other.pem" -days 2 -subj "/CN=other CA" \
    -addext basicConstraints=critical,CA:TRUE 2>/dev/null

tls_case() { # tls_case NAME CERT KEY CA [bad [HOST]] [-- s_server flags]
    name=$1 cert=$2 key=$3 ca=$4 bad=${5:-} host=${6:-localhost}
    port=$((port + 1))
    openssl s_server -quiet -rev -accept "$port" -naccept 1 \
        -cert "$cert" -key "$key" >/dev/null 2>&1 &
    PIDS="$PIDS $!"
    sleep 0.5
    "./$T" tls "$host" "$port" "$ca" $bad >"$D/out" 2>&1
    why=$(sed -n 's/^ *(refused: \(.*\))$/ [\1]/p' "$D/out")
    if grep -q "all bearssl tests passed" "$D/out"; then echo "ok   $name$why"
    else echo "FAIL $name"; cat "$D/out"; fail=1; fi
}

tls_case "TLS 1.2 echo, EC chain to the configured CA" \
    "$D/srv.pem" "$D/srv.key" "$D/ca.pem"
tls_case "TLS 1.2 echo, RSA server key" "$D/rsa.pem" "$D/rsa.key" "$D/ca.pem"
tls_case "certificate from another CA refused" \
    "$D/srv.pem" "$D/srv.key" "$D/other.pem" bad
tls_case "host name mismatch refused" \
    "$D/srv.pem" "$D/srv.key" "$D/ca.pem" bad 127.0.0.1

# TLS 1.3-only server: BearSSL speaks 1.2, so this must fail cleanly
port=$((port + 1))
openssl s_server -quiet -rev -accept "$port" -naccept 1 -tls1_3 \
    -cert "$D/srv.pem" -key "$D/srv.key" >/dev/null 2>&1 &
PIDS="$PIDS $!"
sleep 0.5
"./$T" tls localhost "$port" "$D/ca.pem" bad >"$D/out" 2>&1
why=$(sed -n 's/^ *(refused: \(.*\))$/ [\1]/p' "$D/out")
if grep -q "all bearssl tests passed" "$D/out"
then echo "ok   TLS 1.3-only server refused cleanly$why"
else echo "FAIL TLS 1.3-only server"; cat "$D/out"; fail=1; fi

# whole client over the backend: TLS (socat) + Noise + chat (mock gateway)
if [ ! -x tests/cli/mock_gw_server ]; then
    echo "skip: tests/cli/mock_gw_server not built (make mock-gw)"
elif ! command -v socat >/dev/null; then
    echo "skip: no socat"
else
    port=$((port + 1))
    tests/cli/mock_gw_server "$port" 2>"$D/gw.log" &
    PIDS="$PIDS $!"
    tport=$((port + 1))
    port=$tport
    socat "OPENSSL-LISTEN:$tport,reuseaddr,cert=$D/srv.pem,key=$D/srv.key,verify=0" \
          "TCP:127.0.0.1:$((tport - 1))" 2>/dev/null &
    PIDS="$PIDS $!"
    sleep 0.5
    "./$T" gw "wss://localhost:$tport/v1/noise" "$D/ca.pem" >"$D/out" 2>&1
    if grep -q "ok   gw: reply streamed" "$D/out" && ! grep -q FAIL "$D/out"
    then echo "ok   client: Noise + chat via the mock gateway (wss://, BearSSL)"
    else echo "FAIL client via mock gateway (wss)"; cat "$D/out" "$D/gw.log"; fail=1; fi
fi

[ $fail = 0 ] && echo "all bearssl runs passed"
exit $fail
