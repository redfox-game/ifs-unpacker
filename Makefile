CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra
LDLIBS ?= -lz

all: nifs_unpack nifs_pack

nifs_unpack: nifs_unpack.c nifs_common.c nifs_common.h
	$(CC) $(CFLAGS) -o $@ nifs_unpack.c nifs_common.c $(LDLIBS)

nifs_pack: nifs_pack.c nifs_common.c nifs_common.h
	$(CC) $(CFLAGS) -o $@ nifs_pack.c nifs_common.c $(LDLIBS)

clean:
	rm -f nifs_unpack nifs_unpack.exe nifs_unpack.pdb
	rm -f nifs_pack nifs_pack.exe nifs_pack.pdb

.PHONY: all clean
