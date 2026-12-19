CC ?= cc
CFLAGS ?= -O2 -g
WARN = -std=c17 -Wall -Wextra -Wpedantic -Wconversion -Wshadow
OBJ = build/capture.o build/packet.o build/main.o

.PHONY: all clean
all: pcap-analyzer

pcap-analyzer: $(OBJ)
	$(CC) $(LDFLAGS) $^ $(LDLIBS) -o $@

build/%.o: src/%.c | build
	$(CC) $(CPPFLAGS) $(WARN) $(CFLAGS) -MMD -MP -c $< -o $@

build:
	mkdir -p $@

-include $(OBJ:.o=.d)

clean:
	rm -rf build pcap-analyzer

.PHONY: test sanitize
build/decoder-test: tests/decoder.c build/packet.o src/packet.h
	$(CC) $(CPPFLAGS) $(WARN) $(CFLAGS) -Isrc $< build/packet.o $(LDFLAGS) $(LDLIBS) -o $@

test: pcap-analyzer build/decoder-test
	./build/decoder-test
	sh tests/cli.sh ./pcap-analyzer

SAN = -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
sanitize: | build
	$(CC) $(WARN) $(SAN) $(SAN_LDFLAGS) -Isrc tests/decoder.c src/packet.c -o build/check-decoder
	$(CC) $(WARN) $(SAN) $(SAN_LDFLAGS) src/*.c -o build/check-analyzer
	./build/check-decoder
	sh tests/cli.sh ./build/check-analyzer

.PHONY: report
report:
	$(MAKE) clean
	$(MAKE) all build/decoder-test
	@set -e; \
	output="docs/check-$$(uname -s).txt"; \
	{ \
		date -u '+%Y-%m-%d %H:%M:%S UTC'; \
		uname -srm; \
		$(CC) --version | head -n 1; \
		./build/decoder-test; \
		sh tests/cli.sh ./pcap-analyzer; \
		echo './pcap-analyzer --summary examples/demo.pcap'; \
		./pcap-analyzer --summary examples/demo.pcap; \
	} > build/report.txt; \
	mv build/report.txt "$$output"; \
	cat "$$output"
