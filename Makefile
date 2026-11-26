CFLAGS ?= -O2 -std=c11 -Wall -Wextra -Wpedantic

ror13-triage: ror13_triage.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< $(LDLIBS)

.PHONY: test clean

test: ror13-triage
	sh tests/cli.sh ./ror13-triage

clean:
	rm -f ror13-triage
