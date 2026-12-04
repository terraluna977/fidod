CFLAGS ?= -O2 -Wall -Wextra -D_GNU_SOURCE
SRC = fidod.c ctap2.c prompt.c store.c
fidod: $(SRC) cbor.h ctap2.h cred.h
	$(CC) $(CFLAGS) -o $@ $(SRC) -lcrypto -lsodium
clean:
	rm -f fidod
