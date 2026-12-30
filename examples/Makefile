# Test fixtures: tiny C programs with known memory bugs, built with no
# protections so the recorder sees the raw behaviour.
CFLAGS = -O0 -g -fno-stack-protector -no-pie -w
PROGS = heap_overflow use_after_free double_free stack_smash format_string \
        off_by_one array_index packet crackme int_overflow safe uninit_leak

all: $(PROGS)

%: %.c
	$(CC) $(CFLAGS) -o $@ $<

clean-bins:
	rm -f $(PROGS)
.PHONY: all clean-bins
