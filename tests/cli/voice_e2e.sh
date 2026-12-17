#!/bin/sh
# End-to-end voice runs of muse-cli against local mocks (no network):
# tests/cli/mock_gw_server (gateway + VM) and tests/cli/mock_auth.py (HTTPS
# TTS fallback). Needs sox for the WAV fixtures.
#   make cli mock-gw MBEDTLS=...   then   sh tests/cli/voice_e2e.sh
set -u
CLI=${CLI:-./examples/cli/muse-cli}
GW=./tests/cli/mock_gw_server
D=$(mktemp -d "${TMPDIR:-/tmp}/muse-voice.XXXXXX")
trap 'rm -rf "$D"; kill $AUTH_PID 2>/dev/null' EXIT
AUTH_PID=
fail=0
port=$((20000 + $$ % 20000))

ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; }

gw() { # start the mock gateway on a fresh port: gw [nospeak]
    port=$((port + 1))
    "$GW" "$port" "$@" 2>"$D/gw.log" &
    sleep 0.3
    MUSE_GATEWAY_URL=ws://127.0.0.1:$port/v1/noise
    export MUSE_GATEWAY_URL
}

export MUSE_VM_ID=vm MUSE_GATEWAY_TOKEN=t MUSE_TOKEN_FILE="$D/none"
sox -n -r 44100 -c 2 -b 16 "$D/in.wav" synth 1.5 sine 440
sox -n -r 16000 -c 1 -b 24 "$D/in24.wav" synth 0.5 sine 300

gw
if "$CLI" -f -o "$D/r.mp3" voice "$D/in.wav" >"$D/out" 2>&1 &&
   grep -q "you: heard 36000 samples" "$D/out" &&
   grep -q "Hello from the mock." "$D/out" &&
   grep -q '"metadata":{"thread_is_dictation_used":true},"output_modality":"voice"' "$D/gw.log" &&
   grep -q "last chunk 0 bytes" "$D/gw.log" &&
   grep -q '"voice_id":"v:mock","text":"Hello from the mock."' "$D/gw.log" &&
   head -c 3 "$D/r.mp3" | grep -q ID3; then
    ok "voice turn: 44.1 kHz stereo WAV -> transcript -> reply -> MP3"
else bad "voice turn"; cat "$D/out" "$D/gw.log"; fi
sleep 0.2

gw
if "$CLI" -f dictate "$D/in24.wav" >"$D/out" 2>&1 &&
   grep -q "^heard 1199[89] samples" "$D/out"; then
    ok "dictate: 16 kHz 24-bit WAV resampled to 24 kHz (streaming edge: -1)"
else bad "dictate wav"; cat "$D/out"; fi
sleep 0.2

gw
if sox -n -t raw -r 24000 -e signed -b 16 -c 1 - synth 0.25 sine 300 |
   "$CLI" -f dictate - >"$D/out" 2>&1 && grep -q "^heard 6000 samples" "$D/out"
then ok "dictate: raw s16le on stdin"
else bad "dictate raw"; cat "$D/out"; fi
sleep 0.2

if command -v say >/dev/null 2>&1 &&
   say -o "$D/say.wav" --data-format=LEI16@24000 "hello there"; then
    gw
    if "$CLI" -f dictate "$D/say.wav" >"$D/out" 2>&1 &&
       grep -q "^heard [1-9][0-9]* samples" "$D/out"; then
        ok "dictate: macOS say WAV (JUNK/FLLR chunks)"
    else bad "dictate say"; cat "$D/out"; fi
    sleep 0.2
fi

gw nospeak
if MUSE_TTS=vm "$CLI" speak hi >"$D/out" 2>&1; then bad "speak 404"
elif grep -q "unsupported (HTTP 404) \[not_found\]" "$D/out"; then
    ok "speak: VM without voice.speak reports unsupported"
else bad "speak 404 message"; cat "$D/out"; fi
sleep 0.2

# HTTPS TTS fallback with a session (mock login API)
aport=$((port + 100))
python3 tests/cli/mock_auth.py "$aport" "$D/auth.log" &
AUTH_PID=$!
sleep 0.6
printf 'device_id=11111111-2222-4333-8444-555555555555\nrefresh_token=R-T\naccess_token=ABRA-EXPIRED\n' >"$D/sess"
chmod 600 "$D/sess"
export MUSE_API_BASE=http://127.0.0.1:$aport
export MUSE_PROTON_URL=$MUSE_API_BASE/proton/login
export MUSE_TTS_URL=$MUSE_API_BASE/proton/hatch/voice/tts/stream
if MUSE_TTS=https "$CLI" -t "$D/sess" -o "$D/t.mp3" speak "Hello" >"$D/out" 2>&1 &&
   [ "$(cat "$D/t.mp3")" = "ID3Hello" ] && grep -q "access_token=ABRA-T2" "$D/sess"
then ok "speak: HTTPS TTS, token refreshed after 401"
else bad "https tts"; cat "$D/out"; fi

printf 'device_id=11111111-2222-4333-8444-555555555555\nrefresh_token=R-T\naccess_token=ABRA-T\n' >"$D/sess"
gw nospeak
if "$CLI" -f -t "$D/sess" -o "$D/f.mp3" voice "$D/in.wav" >"$D/out" 2>&1 &&
   grep -q "falling back to HTTPS TTS" "$D/out" &&
   [ "$(cat "$D/f.mp3")" = "ID3Hello from the mock." ]; then
    ok "voice turn: VM speak 404 -> HTTPS TTS fallback"
else bad "voice fallback"; cat "$D/out" "$D/gw.log"; fi
sleep 0.2

if grep -q "ABRA-T\|R-T\|GW-T" "$D/out"; then bad "tokens printed"
else ok "no tokens in CLI output"; fi

[ $fail = 0 ] && echo "all voice e2e runs passed"
exit $fail
