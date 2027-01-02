CC ?= cc
CFLAGS ?= -O2 -g
PREFIX ?= /usr/local
ALL_CFLAGS = -std=gnu11 -D_GNU_SOURCE -Wall -Wextra $(CFLAGS)

SRC = util x86 elf taint detect record report main
OBJ = $(SRC:%=build/%.o) build/viewer.o
VIEWER = $(wildcard viewer/*.js) viewer/style.css viewer/index.html

bloodline: $(OBJ)
	$(CC) $(ALL_CFLAGS) $(LDFLAGS) -o $@ $(OBJ)

build/%.o: src/%.c $(wildcard src/*.h) | build
	$(CC) $(ALL_CFLAGS) -c -o $@ $<

build/viewer.o: src/viewer.S build/viewer.html
	$(CC) -DVIEWER='"build/viewer.html"' -c -o $@ $<

# Inline the stylesheet and the scripts into one page.
build/viewer.html: $(VIEWER) viewer/build.sh | build
	sh viewer/build.sh > $@

build:
	mkdir -p $@

build/disasm: tests/disasm.c build/x86.o build/util.o
	$(CC) $(ALL_CFLAGS) -o $@ $^

# Decoder fuzzing and the whole pipeline under sanitizers.
SAN = -fsanitize=address,undefined -fno-sanitize-recover=all
SANCC ?= clang
fuzz: tests/fuzz_decode.c src/x86.c src/util.c | build
	$(SANCC) $(ALL_CFLAGS) -O1 -g $(SAN) -o build/fuzz $^
	build/fuzz 1 20000000

asan: examples | build
	$(SANCC) $(ALL_CFLAGS) -O1 -g $(SAN) -o build/bl-asan \
	  src/util.c src/x86.c src/elf.c src/taint.c src/detect.c src/record.c src/report.c src/main.c \
	  -Wl,--defsym,viewer_start=0,--defsym,viewer_end=0
	for p in heap_overflow use_after_free double_free stack_smash format_string off_by_one array_index safe uninit_leak; do \
	  printf 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' | \
	  ASAN_OPTIONS=detect_leaks=0 build/bl-asan -q --no-html examples/$$p 2>build/san.log >/dev/null; \
	  if grep -qE 'AddressSanitizer:|runtime error' build/san.log; then cat build/san.log; exit 1; fi; done
	@echo "pipeline clean under AddressSanitizer + UBSan"

examples: bloodline
	$(MAKE) -C examples

test: bloodline build/disasm examples
	python3 tests/decoder.py build/disasm $(firstword $(wildcard /lib/x86_64-linux-gnu/libc.so.6 /lib64/libc.so.6 /usr/lib/libc.so.6))
	sh tests/decode_text.sh
	sh tests/run.sh
	-printf 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB' | ./bloodline -q -o build/check.html examples/stack_smash
	node tests/viewer_check.mjs build/check.html

install: bloodline
	install -Dm755 bloodline $(DESTDIR)$(PREFIX)/bin/bloodline
	install -Dm644 docs/bloodline.1 $(DESTDIR)$(PREFIX)/share/man/man1/bloodline.1

clean:
	rm -rf build bloodline
	$(MAKE) -C examples clean-bins

.PHONY: examples test install clean fuzz asan
