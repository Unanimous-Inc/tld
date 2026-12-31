CC ?= cc
CFLAGS ?= -O3 -g -march=native -flto -pthread -Wall -Wextra -Wshadow -Wno-unused-parameter
LDFLAGS ?= -pthread -ldl
LIBS ?= -lz -lzstd
PREFIX ?= /usr/local

SRCS := $(wildcard src/*.c)
OBJS := $(SRCS:.c=.o)
BIN  := tld

.PHONY: all clean test bench install

all: $(BIN)

$(BIN): $(OBJS)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(OBJS) $(LIBS)

src/%.o: src/%.c include/tld.h src/script.h
	$(CC) $(CFLAGS) -Iinclude -c -o $@ $<

clean:
	rm -f $(OBJS) $(BIN)

test: $(BIN)
	bash tests/run.sh

bench: $(BIN)
	bash bench/run.sh

install: $(BIN)
	install -Dm755 $(BIN) $(DESTDIR)$(PREFIX)/bin/$(BIN)
