CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra
LDLIBS ?= -lz

TARGET = nifs_unpack

all: $(TARGET)

$(TARGET): nifs_unpack.c
	$(CC) $(CFLAGS) -o $@ $< $(LDLIBS)

clean:
	rm -f $(TARGET) $(TARGET).exe $(TARGET).pdb

.PHONY: all clean
