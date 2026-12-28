CC ?= gcc
CFLAGS ?= -O3 -Wall -Wextra -pthread
LDFLAGS ?= -lcrypto -pthread

all: mrcvault

mrcvault: mrcvault.c
	$(CC) $(CFLAGS) mrcvault.c $(LDFLAGS) -o mrcvault

clean:
	rm -f mrcvault
