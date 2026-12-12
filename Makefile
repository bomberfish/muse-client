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
            src/core/mu_x25519.o src/core/mu_noise.o src/core/mu_util.o \
            src/core/mu_pb.o src/core/mu_proto.o src/core/mu_json.o \
            src/core/mu_ws.o src/core/mu_client.o src/core/mu_chat.o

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

TESTS = tests/test_crypto tests/test_noise tests/test_proto tests/test_json \
        tests/test_ws tests/test_client

check: $(TESTS)
	./tests/test_crypto
	./tests/test_noise
	./tests/test_proto
	./tests/test_json
	./tests/test_ws
	./tests/test_client

clean:
	rm -f $(CORE_OBJS) $(LIB) $(TESTS)

.PHONY: all check clean
