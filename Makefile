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
            src/core/mu_voice.o src/core/mu_audio.o \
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

TESTS = tests/test_crypto tests/test_noise tests/test_proto tests/test_json \
        tests/test_ws tests/test_client tests/test_auth tests/test_voice

check: $(TESTS)
	./tests/test_crypto
	./tests/test_noise
	./tests/test_proto
	./tests/test_json
	./tests/test_ws
	./tests/test_client
	./tests/test_auth
	./tests/test_voice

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

clean:
	rm -f $(CORE_OBJS) $(LIB) $(TESTS) backends/posix/muse_posix.o $(CLI) \
	    $(MOCK_GW_SERVER) backends/win32/muse_win32.o $(WIN32_TEST)

.PHONY: all check clean cli mock-gw win32 win32-check
