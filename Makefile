CC ?= cc
CFLAGS ?= -O3 -g -march=native -pthread -Wall -Wextra -Wshadow -Wno-unused-parameter
LDFLAGS ?= -pthread -ldl
LIBS ?= -lz -lzstd
PREFIX ?= /usr/local
PGO ?= 1
PGO_DIR := build/pgo
PGO_BIN := $(PGO_DIR)/tld

SRCS := $(wildcard src/*.c)
OBJS := $(SRCS:.c=.o)
BIN  := tld

ASAN_CFLAGS ?= -O1 -g -fsanitize=address -fno-omit-frame-pointer -pthread -Wall -Wextra -Wshadow -Wno-unused-parameter
ASAN_LDFLAGS ?= -pthread -ldl -fsanitize=address

.PHONY: all clean test bench install asan asan-test

.DELETE_ON_ERROR:

ifeq ($(PGO),1)
CC_IS_CLANG := $(shell $(CC) -E -dM -x c /dev/null 2>/dev/null | grep -q __clang__ && echo 1)
ifeq ($(CC_IS_CLANG),1)
PGO_PROFILE := $(PGO_DIR)/profile/default.profdata
PGO_MERGE = llvm-profdata merge -sparse $(PGO_DIR)/profile/*.profraw -o $(PGO_PROFILE)
else
PGO_PROFILE := $(PGO_DIR)/profile
PGO_MERGE = :
endif

all: $(BIN)

$(BIN): $(SRCS) include/tld.h src/script.h tests/run.sh Makefile
	@rm -rf $(PGO_DIR) && mkdir -p $(PGO_DIR)/profile
	$(CC) $(CFLAGS) -Iinclude -fprofile-generate=$(CURDIR)/$(PGO_DIR)/profile \
		$(LDFLAGS) -fprofile-generate=$(CURDIR)/$(PGO_DIR)/profile \
		-o $(PGO_BIN) $(SRCS) $(LIBS)
	@cp $(PGO_BIN) $(BIN)
	@bash tests/run.sh >/dev/null
	@$(PGO_MERGE)
	$(CC) $(CFLAGS) -Iinclude -fprofile-use=$(CURDIR)/$(PGO_PROFILE) \
		$(LDFLAGS) -o $(PGO_BIN) $(SRCS) $(LIBS)
	@cp $(PGO_BIN) $(BIN)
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

asan:
	$(MAKE) clean
	$(MAKE) CFLAGS="$(ASAN_CFLAGS)" LDFLAGS="$(ASAN_LDFLAGS)"

asan-test: asan
	ASAN_OPTIONS="$${ASAN_OPTIONS:-detect_leaks=0}" bash tests/run.sh

bench: $(BIN)
	bash bench/run.sh

install: $(BIN)
	install -Dm755 $(BIN) $(DESTDIR)$(PREFIX)/bin/$(BIN)
