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

examples: bloodline
	$(MAKE) -C examples

test: bloodline build/disasm examples
	python3 tests/decoder.py build/disasm $(firstword $(wildcard /lib/x86_64-linux-gnu/libc.so.6 /lib64/libc.so.6 /usr/lib/libc.so.6))
	sh tests/run.sh

install: bloodline
	install -Dm755 bloodline $(DESTDIR)$(PREFIX)/bin/bloodline

clean:
	rm -rf build bloodline
	$(MAKE) -C examples clean

.PHONY: examples test install clean
