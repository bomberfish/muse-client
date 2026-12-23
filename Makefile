# muse-client - plain make (no GNU extensions). Override on the command line:
#   make CC=gcc-16
#   make CFLAGS='-O0 -g'
#   make AR=/usr/bin/ar RANLIB=/usr/bin/ranlib   (macOS with GNU binutils in PATH)
CC      = cc
STD     = -std=c89 -pedantic
WARN    = -Wall -Wextra
CFLAGS  = -O2
AR      = ar
RANLIB  = ranlib
ALLCFLAGS = $(STD) $(WARN) $(CFLAGS) -Iinclude

CORE_OBJS = src/core/mu_sha256.o src/core/mu_sha1.o src/core/mu_aesgcm.o \
            src/core/mu_x25519.o src/core/mu_nacl.o src/core/mu_noise.o \
            src/core/mu_util.o \
            src/core/mu_pb.o src/core/mu_proto.o src/core/mu_json.o \
            src/core/mu_ws.o src/core/mu_client.o src/core/mu_chat.o \
            src/core/mu_voice.o src/core/mu_voyager.o src/core/mu_audio.o \
            src/core/mu_http.o src/core/mu_auth.o

LIB = libmuse.a

all: $(LIB)

$(LIB): $(CORE_OBJS)
	rm -f $@
	$(AR) rc $@ $(CORE_OBJS)
	$(RANLIB) $@

.SUFFIXES: .c .o
.c.o:
	$(CC) $(ALLCFLAGS) -c $< -o $@

# Tests link objects directly so they do not depend on the archiver.
tests/test_crypto: tests/test_crypto.c $(CORE_OBJS)
	$(CC) $(ALLCFLAGS) -o $@ tests/test_crypto.c $(CORE_OBJS)

tests/test_noise: tests/test_noise.c $(CORE_OBJS)
	$(CC) $(ALLCFLAGS) -o $@ tests/test_noise.c $(CORE_OBJS)

tests/test_proto: tests/test_proto.c $(CORE_OBJS)
	$(CC) $(ALLCFLAGS) -o $@ tests/test_proto.c $(CORE_OBJS)

tests/test_json: tests/test_json.c $(CORE_OBJS)
	$(CC) $(ALLCFLAGS) -o $@ tests/test_json.c $(CORE_OBJS)

tests/test_ws: tests/test_ws.c $(CORE_OBJS)
	$(CC) $(ALLCFLAGS) -o $@ tests/test_ws.c $(CORE_OBJS)

tests/test_client: tests/test_client.c tests/mock_gw.c tests/mock_gw.h $(CORE_OBJS)
	$(CC) $(ALLCFLAGS) -o $@ tests/test_client.c tests/mock_gw.c $(CORE_OBJS)

tests/test_voice: tests/test_voice.c tests/mock_gw.c tests/mock_gw.h $(CORE_OBJS)
	$(CC) $(ALLCFLAGS) -o $@ tests/test_voice.c tests/mock_gw.c $(CORE_OBJS)

tests/test_auth: tests/test_auth.c $(CORE_OBJS)
	$(CC) $(ALLCFLAGS) -o $@ tests/test_auth.c $(CORE_OBJS)

tests/test_voyager: tests/test_voyager.c $(CORE_OBJS)
	$(CC) $(ALLCFLAGS) -o $@ tests/test_voyager.c $(CORE_OBJS)

TESTS = tests/test_crypto tests/test_noise tests/test_proto tests/test_json \
        tests/test_ws tests/test_client tests/test_auth tests/test_voice \
        tests/test_voyager

check: $(TESTS)
	./tests/test_crypto
	./tests/test_noise
	./tests/test_proto
	./tests/test_json
	./tests/test_ws
	./tests/test_client
	./tests/test_auth
	./tests/test_voice
	./tests/test_voyager

# ---- optional POSIX backend + CLI example (needs mbedTLS 4.x) ----------
# Not part of the portable core: C99 + POSIX, links mbedTLS.
#   make cli MBEDTLS=/opt/homebrew/opt/mbedtls
MBEDTLS   = /usr/local
POSIX_STD = -std=c99 -pedantic
POSIX_CFLAGS = $(POSIX_STD) $(WARN) $(CFLAGS) -Iinclude -Ibackends/posix \
               -I$(MBEDTLS)/include
MBEDTLS_LIBS = -L$(MBEDTLS)/lib -lmbedtls -lmbedx509 -ltfpsacrypto

CLI = examples/cli/muse-cli

backends/posix/muse_posix.o: backends/posix/muse_posix.c backends/posix/muse_posix.h
	$(CC) $(POSIX_CFLAGS) -c backends/posix/muse_posix.c -o $@

$(CLI): examples/cli/muse-cli.c backends/posix/muse_posix.o $(LIB)
	$(CC) $(POSIX_CFLAGS) -o $@ examples/cli/muse-cli.c \
	    backends/posix/muse_posix.o $(LIB) $(MBEDTLS_LIBS)

cli: $(CLI)

# local mock gateway on a TCP port, for muse-cli end-to-end runs (POSIX)
MOCK_GW_SERVER = tests/cli/mock_gw_server
$(MOCK_GW_SERVER): tests/cli/mock_gw_server.c tests/mock_gw.c tests/mock_gw.h $(LIB)
	$(CC) $(POSIX_STD) $(WARN) $(CFLAGS) -Iinclude -o $@ \
	    tests/cli/mock_gw_server.c tests/mock_gw.c $(LIB)

mock-gw: $(MOCK_GW_SERVER)

# ---- optional Win32 backend (Winsock2 + Schannel), C89 --------------------
# Build with a Windows compiler, e.g. from macOS/Linux:
#   make win32 CC=x86_64-w64-mingw32-gcc AR=x86_64-w64-mingw32-ar \
#        RANLIB=x86_64-w64-mingw32-ranlib
# win32-check cross-builds x86_64 and i686 into a temp dir and runs the
# tests under Wine (throwaway prefix; TLS against local openssl/socat).
WIN32_LIBS = -lws2_32 -lsecur32 -lcrypt32 -ladvapi32
WIN32_TEST = tests/win32/test_win32.exe

backends/win32/muse_win32.o: backends/win32/muse_win32.c backends/win32/muse_win32.h
	$(CC) $(ALLCFLAGS) -Ibackends/win32 -c backends/win32/muse_win32.c -o $@

$(WIN32_TEST): tests/win32/test_win32.c backends/win32/muse_win32.o $(LIB)
	$(CC) $(ALLCFLAGS) -Ibackends/win32 -o $@ tests/win32/test_win32.c \
	    backends/win32/muse_win32.o $(LIB) $(WIN32_LIBS)

win32: $(WIN32_TEST)

win32-check: $(MOCK_GW_SERVER)
	sh tests/win32/run.sh x86_64
	sh tests/win32/run.sh i686

# ---- optional BearSSL backend (TLS 1.2 over your byte transport) --------
# backends/bearssl is C89; the vendored BearSSL 0.6 (third_party/bearssl,
# MIT) needs C99 and is built by its own Makefile with its own flags.
#   make bearssl          third_party/bearssl/build/libbearssl.a + backend
#   make bearssl-check    offline tests + local openssl/socat runs
BEARSSL_DIR    = third_party/bearssl
BEARSSL_LIB    = $(BEARSSL_DIR)/build/libbearssl.a
BEARSSL_CFLAGS = -W -Wall $(CFLAGS)
BEARSSL_TEST   = tests/bearssl/test_bearssl

$(BEARSSL_LIB):
	cd $(BEARSSL_DIR) && $(MAKE) lib CC="$(CC)" CFLAGS="$(BEARSSL_CFLAGS)" \
	    AR="$(AR)" LDDLL="$(CC)" LD="$(CC)"

backends/bearssl/muse_bearssl.o: backends/bearssl/muse_bearssl.c \
                                 backends/bearssl/muse_bearssl.h
	$(CC) $(ALLCFLAGS) -Ibackends/bearssl -I$(BEARSSL_DIR)/inc \
	    -c backends/bearssl/muse_bearssl.c -o $@

$(BEARSSL_TEST): tests/bearssl/test_bearssl.c backends/bearssl/muse_bearssl.o \
                 tests/mock_gw.c tests/mock_gw.h $(BEARSSL_LIB) $(CORE_OBJS)
	$(CC) $(ALLCFLAGS) -Ibackends/bearssl -I$(BEARSSL_DIR)/inc -o $@ \
	    tests/bearssl/test_bearssl.c tests/mock_gw.c \
	    backends/bearssl/muse_bearssl.o $(CORE_OBJS) $(BEARSSL_LIB) $(LDFLAGS)

bearssl: $(BEARSSL_LIB) backends/bearssl/muse_bearssl.o

bearssl-check: $(BEARSSL_TEST) $(MOCK_GW_SERVER)
	./$(BEARSSL_TEST)
	sh tests/bearssl/run.sh

# ---- optional browser backend (Emscripten + libcurl.js), C89 -------------
#   make wasm            (emcc on PATH, e.g. after: source emsdk_env.sh)
#   make wasm-check      (headless Chrome against local mocks; see
#                         tests/wasm/run.sh for what it needs)
# Builds the demo page module examples/wasm/muse_demo.{mjs,wasm}. One emcc
# run from the sources, so it does not mix with native objects.
EMCC = emcc
WASM_CORE = $(CORE_OBJS:.o=.c) backends/wasm/muse_wasm.c
WASM_LIBS = backends/wasm/library_muse.js
WASM_HDRS = include/muse/muse.h include/muse/muse_auth.h \
    include/muse/muse_json.h include/muse/muse_voice.h \
    include/muse/muse_audio.h include/muse/muse_voyager.h
WASM_FLAGS = $(STD) $(WARN) -Werror -O2 -Iinclude -Ibackends/wasm \
    --js-library backends/wasm/library_muse.js \
    -sASYNCIFY -sASYNCIFY_STACK_SIZE=65536 -sSTACK_SIZE=262144 \
    -sALLOW_MEMORY_GROWTH -sMODULARIZE -sEXPORT_ES6 -sENVIRONMENT=web \
    -sEXPORTED_RUNTIME_METHODS=ccall
WASM_OUT = examples/wasm/muse_demo.mjs
WASM_DEMO_EXPORTS = _demo_init,_demo_login,_demo_fetch_vms,_demo_connect,_demo_send,_demo_disconnect,_demo_forget
WASM_TEST = tests/wasm/test_wasm.mjs
WASM_TEST_EXPORTS = _t_platform,_t_get,_t_error,_t_gw,_t_gw_result,_t_gw_upgrade_status,_t_gw_error

$(WASM_OUT): $(WASM_CORE) examples/wasm/muse_demo.c examples/wasm/library_demo.js \
             backends/wasm/muse_wasm.h $(WASM_LIBS) $(WASM_HDRS)
	$(EMCC) $(WASM_FLAGS) --js-library examples/wasm/library_demo.js \
	    -sEXPORTED_FUNCTIONS=$(WASM_DEMO_EXPORTS) \
	    $(WASM_CORE) examples/wasm/muse_demo.c -o $@

$(WASM_TEST): $(WASM_CORE) tests/wasm/test_wasm.c backends/wasm/muse_wasm.h \
              $(WASM_LIBS) $(WASM_HDRS)
	$(EMCC) $(WASM_FLAGS) -sEXPORTED_FUNCTIONS=$(WASM_TEST_EXPORTS) \
	    $(WASM_CORE) tests/wasm/test_wasm.c -o $@

wasm: $(WASM_OUT)

# paths of the npm packages used by the browser tests (not vendored)
LIBCURL_JS =
WISP_JS =
PLAYWRIGHT_CORE =
wasm-check: $(WASM_OUT) $(WASM_TEST) $(MOCK_GW_SERVER)
	LIBCURL_JS="$(LIBCURL_JS)" WISP_JS="$(WISP_JS)" \
	PLAYWRIGHT_CORE="$(PLAYWRIGHT_CORE)" sh tests/wasm/run.sh

clean:
	rm -f $(CORE_OBJS) $(LIB) $(TESTS) backends/posix/muse_posix.o $(CLI) \
	    $(MOCK_GW_SERVER) backends/win32/muse_win32.o $(WIN32_TEST) \
	    $(WASM_OUT) examples/wasm/muse_demo.wasm $(WASM_TEST) \
	    tests/wasm/test_wasm.wasm backends/bearssl/muse_bearssl.o \
	    $(BEARSSL_TEST) $(BEARSSL_LIB) $(BEARSSL_DIR)/build/obj/*.o

.PHONY: all check clean cli mock-gw win32 win32-check wasm wasm-check \
        bearssl bearssl-check
