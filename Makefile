CC = gcc
CFLAGS = -Wall -Wextra -pedantic
LIBS = -lpcap 

# Build both versions
all: sniffer mini-sniffer

# Original version
sniffer: sniffer-0.80.o
	$(CC) -o $@ $^ $(LIBS)

sniffer-0.80.o: sniffer-0.80.c
	$(CC) -c -o $@ $< $(CFLAGS)

# Simplified version
mini-sniffer: mini-sniffer.o
	$(CC) -o $@ $^ $(LIBS)

mini-sniffer.o: mini-sniffer.c
	$(CC) -c -o $@ $< $(CFLAGS)

clean:
	rm -f *.o sniffer mini-sniffer *.pcap *.log *.txt
