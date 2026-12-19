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
