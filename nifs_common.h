/*
 * nifs_common.h -- shared types and primitives for the NIFS tools
 *
 * See docs/NIFS.md for the format notes.
 */

#ifndef NIFS_COMMON_H
#define NIFS_COMMON_H

#include <stdint.h>
#include <stddef.h>

#define NIFS_MASK           0xFFFFFFFFu

#define NIFS_MAGIC          0x7366696E  /* 'nifs' */
#define HET_MAGIC           0x1A544548  /* 'HET\x1a' */
#define BET_MAGIC           0x1A544542  /* 'BET\x1a' */

#define MPQ_FILE_COMPRESS   0x00000200
#define MPQ_FILE_ENCRYPTED  0x00010000
#define MPQ_FILE_FIX_KEY    0x00020000
#define MPQ_FILE_SECTOR_CRC 0x04000000
#define MPQ_FILE_EXISTS     0x80000000
#define MPQ_FILE_DELETE     0x08000000

/* sidecar file written by nifs_unpack, read by nifs_pack */
#define NIFS_MANIFEST_NAME  ".nifs-manifest.tsv"

typedef struct {
	uint32_t Magic;
	uint32_t HeaderSize;
	uint16_t Version;
	uint16_t SectorSize;

	uint64_t ArchiveSize;
	uint64_t BetTablePos;
	uint64_t HetTablePos;
	uint64_t MD5TablePos;
	uint64_t BitmapPos;

	uint64_t HetTableSize;
	uint64_t BetTableSize;
	uint64_t MD5TableSize;
	uint64_t BitmapSize;

	uint32_t MD5PieceSize;
	uint32_t RawChunkSize;
} __attribute__((packed)) IFSHeader;

typedef struct {
	uint32_t Magic;
	uint32_t Version;
	uint32_t DataSize;      /* body size, excluding this 12-byte header */
} __attribute__((packed)) IFSSubHeader;

typedef struct {
	uint32_t TableSize;
	uint32_t EntryCount;
	uint32_t HashTableSize;
	uint32_t HashEntrySize;
	uint32_t IndexSizeTotal;
	uint32_t IndexSizeExtra;
	uint32_t IndexSize;
	uint32_t BlockTableSize;
} __attribute__((packed)) IFSHetTable;

typedef struct {
	uint32_t TableSize;
	uint32_t EntryCount;
	uint32_t TableEntrySize;

	uint32_t BitIndexFilePos;
	uint32_t BitIndexFileSize;
	uint32_t BitIndexCmpSize;
	uint32_t BitIndexFlagPos;
	uint32_t BitIndexHashPos;

	uint32_t UnknownRepeatPos;

	uint32_t BitCountFilePos;
	uint32_t BitCountFileSize;
	uint32_t BitCountCmpSize;
	uint32_t BitCountFlagSize;
	uint32_t BitCountHashSize;

	uint32_t UnknownZero;

	uint32_t HashSizeTotal;
	uint32_t HashSizeExtra;
	uint32_t HashSize;

	uint32_t HashArraySize;   /* size of the BET hash array, in bytes */
	uint32_t ExtraBitIndex;   /* generic 64-bit field in the entry */
	uint32_t ExtraBitCount;
} __attribute__((packed)) IFSBetTable;

typedef struct {
	uint32_t Index;
	uint32_t FilePos;
	uint32_t FileSize;
	uint32_t CmpSize;
	uint32_t Flags;
	uint64_t Extra;
} IFSEntry;

/* crypto */
extern uint32_t IFSEncryptionTable[0x500];
void BuildIFSEncryptionTable(void);
uint32_t HashString(const char *Value, uint32_t HashOffset);
void DecryptIFSBlock(uint32_t *Data, uint32_t Dwords, uint32_t Hash);
void EncryptIFSBlock(uint32_t *Data, uint32_t Dwords, uint32_t Hash);
uint32_t PasswordKey(const char *pw);

/* md5 */
typedef struct {
	uint32_t h[4];
	uint64_t len;
	uint8_t buf[64];
	size_t fill;
} MD5_CTX;

void md5_init(MD5_CTX *c);
void md5_update(MD5_CTX *c, const void *data, size_t n);
void md5_final(MD5_CTX *c, uint8_t out[16]);

/* bit / byte helpers (LSB-first bit order, as used by the game) */
uint64_t ReadBits(const uint8_t *buf, uint64_t bitoff, uint32_t n);
void WriteBits(uint8_t *buf, uint64_t bitoff, uint32_t n, uint64_t v);
uint32_t le32(const uint8_t *p);
uint32_t rd32(const uint8_t *p, size_t avail);
uint32_t rd16(const uint8_t *p, size_t avail);
uint64_t NameHash(const char *name);

#endif /* NIFS_COMMON_H */
