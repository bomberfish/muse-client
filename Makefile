# muse-client - plain POSIX make. Override CC / CFLAGS as needed, e.g.
#   make CC=gcc-16
#   make CFLAGS='-std=c89 -O0'
CC      ?= cc
STD     ?= -std=c89 -pedantic
WARN    ?= -Wall -Wextra
CFLAGS  ?= -O2
ALLCFLAGS = $(STD) $(WARN) $(CFLAGS) -Iinclude
AR      ?= ar

CORE_OBJS = src/core/mu_sha256.o src/core/mu_aesgcm.o src/core/mu_x25519.o

LIB = libmuse.a

all: $(LIB)

$(LIB): $(CORE_OBJS)
	$(AR) rcs $@ $(CORE_OBJS)

.c.o:
	$(CC) $(ALLCFLAGS) -c $< -o $@

tests/test_crypto: tests/test_crypto.c $(LIB)
	$(CC) $(ALLCFLAGS) -o $@ tests/test_crypto.c $(LIB)

check: tests/test_crypto
	./tests/test_crypto

clean:
	rm -f $(CORE_OBJS) $(LIB) tests/test_crypto

.PHONY: all check clean
