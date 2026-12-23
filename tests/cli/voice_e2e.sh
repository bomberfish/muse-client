#!/bin/sh
# End-to-end voice runs of muse-cli against local mocks (no network):
# tests/cli/mock_gw_server (gateway + VM) and tests/cli/mock_auth.py (HTTPS
# TTS fallback) and tests/cli/mock_voyager.py. Needs python3.
#   make cli mock-gw MBEDTLS=...   then   sh tests/cli/voice_e2e.sh
set -u
CLI=${CLI:-./examples/cli/muse-cli}
[ -x "$CLI" ] || { echo "build muse-cli first (make cli mock-gw)"; exit 1; }
GW=./tests/cli/mock_gw_server
D=$(mktemp -d "${TMPDIR:-/tmp}/muse-voice.XXXXXX")
trap 'rm -rf "$D"; kill $GW_PIDS $AUTH_PID $VOY_PID 2>/dev/null' EXIT
GW_PIDS=
AUTH_PID=
VOY_PID=
fail=0
port=$((20000 + $$ % 20000))

ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; }

tone() { # tone RATE CHANNELS BITS SECONDS FILE: a WAV, or raw if *.raw
    python3 -c '
import math, sys, wave
rate, ch, bits, sec, path = sys.argv[1:]
rate, ch, w = int(rate), int(ch), int(bits) // 8
d = b"".join(int(math.sin(i * 0.1) * 0.5 * 2 ** (8 * w - 1))
             .to_bytes(w, "little", signed=True) * ch
             for i in range(int(rate * float(sec))))
if path.endswith(".raw"):
    open(path, "wb").write(d)
else:
    f = wave.open(path, "wb")
    f.setparams((ch, w, rate, 0, "NONE", "")); f.writeframes(d); f.close()
' "$@"
}

gw() { # start the mock gateway on a fresh port: gw [MODE]
    port=$((port + 1))
    "$GW" "$port" "$@" 2>"$D/gw.log" &
    GW_PIDS="$GW_PIDS $!"
    sleep 0.3
    MUSE_GATEWAY_URL=ws://127.0.0.1:$port/v1/noise
    export MUSE_GATEWAY_URL
}

export MUSE_VM_ID=vm MUSE_GATEWAY_TOKEN=t MUSE_TOKEN_FILE="$D/none"
tone 44100 2 16 1.5 "$D/in.wav"
tone 16000 1 24 0.5 "$D/in24.wav"
tone 24000 1 16 0.25 "$D/in.raw"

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
if cat "$D/in.raw" | "$CLI" -f dictate - >"$D/out" 2>&1 && grep -q "^heard 6000 samples" "$D/out"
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

# ---- the live dictation failure: HTTP 500 from the VM's speech service ----
export MUSE_VOYAGER_URL=ws://127.0.0.1:$((port + 200))/voyager/v1/asr/duplex
python3 tests/cli/mock_voyager.py $((port + 200)) "$D/voy.log" &
VOY_PID=$!
sleep 0.5
E500="VM dictation failed: server error (HTTP 500) \[internal_error\]: streaming asr upstream closed the session"
cp "$D/out" "$D/all"

gw asr500web
if cat "$D/in.raw" | "$CLI" -v -f dictate - >"$D/out" 2>&1 &&
   grep -q "$E500" "$D/out" && grep -q "^heard 6000 samples" "$D/out" &&
   [ "$(grep -c "mock: POST /api/voice/dictation" "$D/gw.log")" = 2 ]; then
    ok "dictate: 500 -> retry with native headers, raw stdin replayed"
else bad "native header retry"; cat "$D/out" "$D/gw.log"; fi
cat "$D/out" >>"$D/all"; sleep 0.2

gw asr500
if "$CLI" -v -f -t "$D/sess" -o "$D/v.mp3" voice "$D/in.wav" >"$D/out" 2>&1 &&
   [ "$(grep -c "$E500" "$D/out")" = 2 ] &&
   grep -q "you: voyager 36000 samples" "$D/out" &&
   grep -q '"thread_is_dictation_used":true' "$D/gw.log" &&
   grep -q '"audioEncoding": "PCM_24KHZ", "authorization": "ok", "mode": "PUSH_TO_TALK", "model": "prod_hatch_macos"' "$D/voy.log" &&
   head -c 3 "$D/v.mp3" | grep -q ID3; then
    ok "voice turn: VM 500 twice -> Voyager -> reply -> MP3"
else bad "voyager fallback"; cat "$D/out" "$D/gw.log" "$D/voy.log"; fi
cat "$D/out" >>"$D/all"; sleep 0.2

gw asr500
if MUSE_DICTATION=voyager "$CLI" -t "$D/sess" dictate "$D/in24.wav" >"$D/out" 2>&1 &&
   grep -q "^voyager 1199[89] samples" "$D/out" &&
   ! grep -q "voice/dictation" "$D/gw.log" && grep -q "closed 1000" "$D/voy.log"; then
    ok "dictate: MUSE_DICTATION=voyager skips the VM (real-time pace)"
else bad "voyager only"; cat "$D/out" "$D/gw.log"; fi
cat "$D/out" >>"$D/all"; sleep 0.2

gw asr500
if MUSE_DICTATION=vm MUSE_DICTATION_HEADERS=web "$CLI" -f -t "$D/sess" dictate "$D/in.wav" >"$D/out" 2>&1
then bad "vm only"
elif grep -q "$E500" "$D/out" && ! grep -qi "voyager\|trying" "$D/out" &&
     [ "$(grep -c "mock: POST /api/voice/dictation" "$D/gw.log")" = 1 ]; then
    ok "dictate: MUSE_DICTATION=vm with web headers, one attempt"
else bad "vm only output"; cat "$D/out" "$D/gw.log"; fi
cat "$D/out" >>"$D/all"; sleep 0.2

gw asr500
if "$CLI" -f dictate "$D/in.wav" >"$D/out" 2>&1; then bad "no session"
elif grep -q "no Voyager fallback without a session" "$D/out"; then
    ok "dictate: 500 without a session says why there is no fallback"
else bad "no session output"; cat "$D/out"; fi
cat "$D/out" >>"$D/all"

if grep -q "ABRA-T\|R-T\|GW-T" "$D/all"; then bad "tokens printed"
else ok "no tokens in CLI output"; fi

[ $fail = 0 ] && echo "all voice e2e runs passed"
exit $fail
