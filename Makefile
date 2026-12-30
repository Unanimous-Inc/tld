CC ?= cc
CFLAGS ?= -O3 -g -march=native -pthread -Wall -Wextra -Wshadow -Wno-unused-parameter
LDFLAGS ?= -pthread -ldl
LIBS ?= -lz -lzstd
PREFIX ?= /usr/local
PGO ?= 1
PGO_DIR := build/pgo

SRCS := $(wildcard src/*.c)
OBJS := $(SRCS:.c=.o)
BIN  := tld

.PHONY: all clean test bench install pgo

ifeq ($(PGO),1)
all: $(BIN)

$(BIN): $(SRCS) include/tld.h src/script.h tests/run.sh Makefile
	@rm -rf $(PGO_DIR) && mkdir -p $(PGO_DIR)/profile
	$(CC) $(CFLAGS) -Iinclude -fprofile-generate=$(CURDIR)/$(PGO_DIR)/profile \
		$(LDFLAGS) -fprofile-generate=$(CURDIR)/$(PGO_DIR)/profile \
		-o $(PGO_DIR)/tld-instrumented $(SRCS) $(LIBS)
	@cp $(PGO_DIR)/tld-instrumented $(BIN)
	@bash tests/run.sh >/dev/null
	@rm -f $(BIN)
	$(CC) $(CFLAGS) -Iinclude -fprofile-use=$(CURDIR)/$(PGO_DIR)/profile \
		-Wno-missing-profile $(LDFLAGS) -o $(BIN) $(SRCS) $(LIBS)
else
all: $(BIN)

$(BIN): $(OBJS)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(OBJS) $(LIBS)

src/%.o: src/%.c include/tld.h src/script.h
	$(CC) $(CFLAGS) -Iinclude -c -o $@ $<
endif

clean:
	rm -rf $(OBJS) $(BIN) $(PGO_DIR)

test: $(BIN)
	bash tests/run.sh

bench: $(BIN)
	bash bench/run.sh

install: $(BIN)
	install -Dm755 $(BIN) $(DESTDIR)$(PREFIX)/bin/$(BIN)
