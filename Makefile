# set gcc as default if CC is not set

GIT_VERSION = $(shell git describe --tags --always --dirty=-wip)

# Ugly hack to get version if git isn't installed
ifeq ($(GIT_VERSION),)
  GIT_VERSION = $(shell grep -E -o -m 1 "[0-9]+\.[0-9]+\.[0-9]+" Changelog)
endif

# Detect OS
OS := $(shell uname)
ARCH := $(shell uname -m)

# Handle different version of Make
ifeq ($(OS), SunOS)
	ifndef $(CC)
		CC=gcc
	endif
	ifndef $(PREFIX)
		PREFIX = /usr
	endif
else
	CC ?= gcc
	PREFIX ?= /usr
endif

SRCS      = sslscan.c pqc.c json.c export.c targets.c workers.c
BINDIR    = $(PREFIX)/bin
MANDIR    = $(PREFIX)/share/man
MAN1DIR   = $(MANDIR)/man1

WARNINGS  = -Wall -Wformat=2 -Wformat-security -Wno-deprecated-declarations
DEFINES   = -DVERSION=\"$(GIT_VERSION)\"

# for dynamic linking
LIBS      = -lssl -lcrypto
ifneq ($(OS), FreeBSD)
ifneq ($(findstring MINGW64,$(OS)),MINGW64)
	LIBS += -ldl
else
	LIBS += -lwsock32 -lWs2_32
endif
endif
ifeq ($(OS), SunOS)
	CFLAGS += -m64
	LIBS   += -lsocket -lnsl
endif

# Enable checks for buffer overflows, add stack protectors, generate position
# independent code, mark the relocation table read-only, and mark the global
# offset table read-only.
CFLAGS  += -D_FORTIFY_SOURCE=2 -fstack-protector-all -fPIE

# Don't enable some hardening flags on OS X because it uses an old version of Clang
ifneq ($(OS), Darwin)
ifneq ($(OS), SunOS)
ifneq ($(findstring CYGWIN,$(OS)),CYGWIN)
ifneq ($(findstring MINGW64,$(OS)),MINGW64)
	LDFLAGS += -pie -z relro -z now
else
	LDFLAGS += -pie
endif
endif
endif
endif

# Force C11 mode to fix the build on very old version of GCC
CFLAGS += -std=gnu11

# for static linking
ifeq ($(STATIC_BUILD), TRUE)
PWD          = $(shell pwd)/openssl
LDFLAGS      += -L${PWD}/
CFLAGS       += -I${PWD}/include/ -I${PWD}/
ifeq ($(OS), Darwin)
LIBS	     = ./openssl/libssl.a ./openssl/libcrypto.a -lz -lpthread
else
LIBS         = -lssl -lcrypto -lz -lpthread
endif
ifneq ($(OS), FreeBSD)
ifneq ($(findstring CYGWIN,$(OS)),CYGWIN)
	LIBS += -ldl
endif
endif
ifeq ($(OS), SunOS)
	LIBS += -lsocket -lnsl
endif
GIT_VERSION  := $(GIT_VERSION)-static
else
# for dynamic linking
LDFLAGS   += -L/usr/local/lib -L/usr/local/ssl/lib -L/usr/local/opt/openssl/lib -L/opt/local/lib
CFLAGS    += -I/usr/local/include -I/usr/local/ssl/include -I/usr/local/ssl/include/openssl -I/usr/local/opt/openssl/include -I/opt/local/include -I/opt/local/include/openssl
endif

# If -j wasn't passed to make, find the number of processors on the system.
# Uses /usr/bin/nproc if available, otherwise defaults to 1.
ifeq (,$(findstring -j,$(MAKEFLAGS)))
        JOBS_ARG = -j1
        ifneq (,$(wildcard /usr/bin/nproc))
                JOBS_ARG = -j`/usr/bin/nproc --all`
        endif
        ifeq ($(OS), Darwin)
                JOBS_ARG = -j`sysctl -n hw.ncpu`
        endif
endif

.PHONY: all check analyze sslscan clean realclean install uninstall static opensslpull

all: sslscan
	@echo
	@echo "==========="
	@echo "| WARNING |"
	@echo "==========="
	@echo
	@echo "Building against system OpenSSL. Compression and other checks may not be possible."
	@echo "It is recommended that you statically build sslscan with  \`make static\`."
	@echo

sslscan: $(SRCS)
	$(CC) -o $@ ${WARNINGS} ${LDFLAGS} ${CFLAGS} ${CPPFLAGS} ${DEFINES} ${SRCS} ${LIBS}

install:
	@if [ ! -f sslscan ] ; then \
		echo "\n=========\n| ERROR |\n========="; \
		echo "Before installing you need to build sslscan with either \`make\` or \`make static\`\n"; \
		exit 1; \
	fi
ifeq ($(OS), Darwin)
	install -d $(DESTDIR)$(BINDIR)/;
	install sslscan $(DESTDIR)$(BINDIR)/sslscan;
	install -d $(DESTDIR)$(MAN1DIR)/;
	install sslscan.1 $(DESTDIR)$(MAN1DIR)/sslscan.1;
else
	install -D sslscan $(DESTDIR)$(BINDIR)/sslscan;
	install -D sslscan.1 $(DESTDIR)$(MAN1DIR)/sslscan.1;
endif

uninstall:
	rm -f $(DESTDIR)$(BINDIR)/sslscan
	rm -f $(DESTDIR)$(MAN1DIR)/sslscan.1

.openssl.is.fresh: opensslpull
	@true

opensslpull:
	upstream=`git ls-remote https://github.com/openssl/openssl | grep -Eo '(openssl-3\.5\.[0-9]+)' | sort -V | tail -n 1` ; \
	if [ -d openssl -a -d openssl/.git ]; then \
		if [ "$$upstream" != "`cd ./openssl && git describe --exact-match --tags`" ]; then \
			cd ./openssl && git fetch --depth 1 origin refs/tags/$$upstream:refs/tags/$$upstream && git checkout $$upstream && touch ../.openssl.is.fresh ; \
		fi \
	else \
		git clone --depth 1 -b $$upstream https://github.com/openssl/openssl ./openssl && cd ./openssl && touch ../.openssl.is.fresh ; \
	fi

openssl/Makefile: .openssl.is.fresh
	cd ./openssl; ./Configure -v -fstack-protector-all -D_FORTIFY_SOURCE=2 -fPIC no-shared enable-weak-ssl-ciphers zlib

openssl/libcrypto.a: openssl/Makefile
	$(MAKE) $(JOBS_ARG) -C openssl depend
	$(MAKE) $(JOBS_ARG) -C openssl build_libs
#	$(MAKE) $(JOBS_ARG) -C openssl test # Disabled because this takes 45+ minutes for OpenSSL v1.1.1.

static: openssl/libcrypto.a
	$(MAKE) $(JOBS_ARG) sslscan STATIC_BUILD=TRUE

docker:
	docker build -t sslscan:sslscan .

test:	static
	./docker_test.sh

# Unit tests for the post-quantum policy and the JSON writer, then a scan of local OpenSSL servers.
check: sslscan
	$(CC) -std=gnu11 ${WARNINGS} -g -fsanitize=address,undefined -o tests/test_pqc pqc.c tests/test_pqc.c
	./tests/test_pqc
	$(CC) -std=gnu11 ${WARNINGS} -g -fsanitize=address,undefined -o tests/test_json json.c tests/test_json.c
	./tests/test_json
	$(CC) -std=gnu11 ${WARNINGS} -g -fsanitize=address,undefined -o tests/test_export export.c json.c pqc.c tests/test_export.c
	./tests/test_export
	$(CC) -std=gnu11 ${WARNINGS} -g -fsanitize=address,undefined -o tests/test_targets targets.c tests/test_targets.c
	./tests/test_targets
	$(CC) -std=gnu11 ${WARNINGS} -g -fsanitize=address,undefined -o tests/test_workers workers.c tests/test_workers.c
	./tests/test_workers
	python3 tests/test_json_scan.py
	python3 tests/test_parallel.py
	-$(CC) -o tests/quic_server ${LDFLAGS} ${CFLAGS} ${CPPFLAGS} tests/quic_server.c ${LIBS} # Needs OpenSSL 3.5's QUIC server; the test is skipped without it.
	./tests/test_pqc_scan.sh

# Fuzzes the parsers of what servers send, for FUZZ_SECONDS (needs a clang with libFuzzer; set FUZZ_CC to it).
FUZZ_CC ?= clang
FUZZ_SECONDS ?= 300
fuzz:
	$(FUZZ_CC) -std=gnu11 -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined -o tests/fuzz_pqc tests/fuzz_pqc.c pqc.c
	python3 tests/fuzz_seeds.py tests/fuzz_corpus
	./tests/fuzz_pqc -max_len=4096 -max_total_time=$(FUZZ_SECONDS) tests/fuzz_corpus
	$(FUZZ_CC) -std=gnu11 -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined -o tests/fuzz_json tests/fuzz_json.c json.c
	mkdir -p tests/fuzz_corpus_json
	./tests/fuzz_json -max_len=4096 -max_total_time=$(FUZZ_SECONDS) tests/fuzz_corpus_json
	$(FUZZ_CC) -std=gnu11 -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined -o tests/fuzz_targets tests/fuzz_targets.c targets.c
	mkdir -p tests/fuzz_corpus_targets
	cp tests/nmap/* tests/fuzz_corpus_targets
	./tests/fuzz_targets -max_len=8192 -dict=tests/fuzz_targets.dict -max_total_time=$(FUZZ_SECONDS) tests/fuzz_corpus_targets

# Runs the clang static analyzer; any report fails the build.
ANALYZE_CC ?= $(FUZZ_CC)
analyze:
	for f in $(SRCS); do $(ANALYZE_CC) --analyze -Xclang -analyzer-werror $(CFLAGS) $(CPPFLAGS) $(DEFINES) -o /dev/null $$f || exit 1; done

clean:
	rm -f sslscan tests/test_pqc tests/test_json tests/test_export tests/test_targets tests/test_workers tests/quic_server tests/fuzz_pqc tests/fuzz_json tests/fuzz_targets

realclean: clean
	if [ -d openssl ]; then ( rm -rf openssl ); fi;
	rm -f .openssl.is.fresh
