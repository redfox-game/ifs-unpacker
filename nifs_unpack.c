/*
 * nifs_unpack.c -- Tencent NIFS (.ifs) archive extractor
 *
 * Based on halloweeks/ifs-unpacker (pubg_nifs_unpack.c), rewritten for the
 * NIFS variant used by the game "狐妖小红娘" (Unity 2017.4.28f1).
 *
 * Differences from the PUBG variant (see docs/NIFS.md):
 *   - HET/BET tables carry a 12-byte wrapper ('HET\x1a'/'BET\x1a', ver, size)
 *   - table key schedule is (((~key)<<21)+0x11111111)|(key>>11)
 *   - table keys: HashString("(hash table)"/"(block table)", 0x300)
 *     or, when a password is set, sum(md5_hex(password) bytes)
 *   - file names are 64-bit hashes of a custom 3-accumulator hash
 *     (lowercase, '/' -> '\'), not MPQ NAME_A/NAME_B
 *   - sectors carry a compression byte only when the sector is smaller
 *     than its uncompressed size
 *   - flags & 0x10000 files are encrypted with HashString(basename, 0x300)
 *     and the sector offset table itself is encrypted (key - 1)
 *
 * Build:
 *   cc -O2 -o ifs_unpack nifs_unpack.c -lz
 *   optional: -DHAVE_BZIP2 -lbz2   (mask 0x10 / 0x12)
 *             -DHAVE_LZMA  -llzma  (mask 0x20)
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <time.h>
#include <sys/stat.h>
#include <zlib.h>

#ifdef HAVE_BZIP2
#include <bzlib.h>
#endif
#ifdef HAVE_LZMA
#include <lzma.h>
#endif

#if defined(_WIN32)
#include <direct.h>
#include <fcntl.h>
#include <io.h>
#define MKDIR(p) _mkdir(p)
#define FSEEK64(f, o) _fseeki64((f), (__int64)(o), SEEK_SET)
#define FSEEK_END(f) _fseeki64((f), 0, SEEK_END)
#define FTELL64(f) _ftelli64(f)
#else
#include <unistd.h>
#define MKDIR(p) mkdir((p), 0775)
#define FSEEK64(f, o) fseeko((f), (off_t)(o), SEEK_SET)
#define FSEEK_END(f) fseeko((f), 0, SEEK_END)
#define FTELL64(f) ftello(f)
#endif

#define NIFS_MAGIC      0x7366696E  /* 'nifs' */
#define HET_MAGIC       0x1A544548  /* 'HET\x1a' */
#define BET_MAGIC       0x1A544542  /* 'BET\x1a' */

#define MPQ_FILE_COMPRESS   0x00000200
#define MPQ_FILE_ENCRYPTED  0x00010000
#define MPQ_FILE_FIX_KEY    0x00020000
#define MPQ_FILE_SECTOR_CRC 0x04000000
#define MPQ_FILE_EXISTS     0x80000000
#define MPQ_FILE_DELETE     0x08000000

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

static uint32_t IFSEncryptionTable[0x500];

/* ------------------------------------------------------------------ */
/* crypto                                                              */
/* ------------------------------------------------------------------ */

static void BuildIFSEncryptionTable(void)
{
	int32_t r = 0x100001;
	uint32_t seed;

	for (int i = 0; i < 0x100; i++) {
		for (int j = 0; j < 5; j++) {
			div_t qt = div(r * 125 + 3, 0x2AAAAB);
			r = qt.rem;
			seed = (uint32_t)(r & 0xFFFF) << 16;

			qt = div(r * 125 + 3, 0x2AAAAB);
			r = qt.rem;
			seed |= (uint32_t)(r & 0xFFFF);

			IFSEncryptionTable[0x100 * j + i] = seed;
		}
	}
}

static uint32_t HashString(const char *Value, uint32_t HashOffset)
{
	uint32_t hash = 0x7FED7FED, seed = 0xEEEEEEEE;
	uint32_t b;

	for (size_t i = 0; Value[i]; i++) {
		b = (uint8_t)Value[i];
		if (b >= 'a' && b <= 'z')
			b -= 0x20;
		hash = IFSEncryptionTable[HashOffset + b] ^ (hash + seed);
		seed += hash + (seed << 5) + b + 3;
	}
	return hash;
}

/*
 * Same as StormLib DecryptMpqBlock, but the game ships this key schedule:
 *   key = (((~key) << 21) + 0x11111111) | (key >> 11)
 * (asm: MVNS / LSLS#21 / ADD / ORR.LSR#11 at libgcloud.so sub_2E5C4C)
 */
static void DecryptIFSBlock(uint32_t *Data, uint32_t Dwords, uint32_t Hash)
{
	uint32_t Temp = 0xEEEEEEEE;

	for (uint32_t i = 0; i < Dwords; i++) {
		uint32_t Buf;
		Temp += IFSEncryptionTable[0x400 + (Hash & 0xFF)];
		Buf = Data[i] ^ (Temp + Hash);
		Data[i] = Buf;
		Temp += Buf + (Temp << 5) + 3;
		Hash = (Hash >> 11) | (0x11111111 + ((Hash ^ 0x7FF) << 21));
	}
}

/* ------------------------------------------------------------------ */
/* MD5 (only used for the optional archive password)                   */
/* ------------------------------------------------------------------ */

typedef struct {
	uint32_t h[4];
	uint64_t len;
	uint8_t buf[64];
	size_t fill;
} MD5_CTX;

static uint32_t rol32(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }

static void md5_block(MD5_CTX *c, const uint8_t *p)
{
	static const uint32_t K[64] = {
		0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,0xa8304613,0xfd469501,
		0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,0x6b901122,0xfd987193,0xa679438e,0x49b40821,
		0xf61e2562,0xc040b340,0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,
		0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,0x676f02d9,0x8d2a4c8a,
		0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,
		0x289b7ec6,0xeaa127fa,0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,
		0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,0xffeff47d,0x85845dd1,
		0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391
	};
	static const int S[64] = {
		7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,
		5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,
		4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,
		6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21
	};
	uint32_t w[16], a = c->h[0], b = c->h[1], cc = c->h[2], d = c->h[3];

	for (int i = 0; i < 16; i++)
		w[i] = (uint32_t)p[i * 4] | ((uint32_t)p[i * 4 + 1] << 8)
		     | ((uint32_t)p[i * 4 + 2] << 16) | ((uint32_t)p[i * 4 + 3] << 24);

	for (int i = 0; i < 64; i++) {
		uint32_t f, g;
		if (i < 16)      { f = (b & cc) | (~b & d); g = (uint32_t)i; }
		else if (i < 32) { f = (d & b) | (~d & cc); g = (5 * i + 1) & 15; }
		else if (i < 48) { f = b ^ cc ^ d;          g = (3 * i + 5) & 15; }
		else             { f = cc ^ (b | ~d);       g = (7 * i) & 15; }
		uint32_t tmp = d;
		d = cc;
		cc = b;
		b = b + rol32(a + f + K[i] + w[g], S[i]);
		a = tmp;
	}
	c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d;
}

static void md5_init(MD5_CTX *c)
{
	c->h[0] = 0x67452301; c->h[1] = 0xEFCDAB89;
	c->h[2] = 0x98BADCFE; c->h[3] = 0x10325476;
	c->len = 0; c->fill = 0;
}

static void md5_update(MD5_CTX *c, const void *data, size_t n)
{
	const uint8_t *p = (const uint8_t *)data;
	c->len += n;
	while (n) {
		size_t take = 64 - c->fill;
		if (take > n) take = n;
		memcpy(c->buf + c->fill, p, take);
		c->fill += take; p += take; n -= take;
		if (c->fill == 64) { md5_block(c, c->buf); c->fill = 0; }
	}
}

static void md5_final(MD5_CTX *c, uint8_t out[16])
{
	uint64_t bits = c->len * 8;
	uint8_t pad = 0x80, zero = 0;

	md5_update(c, &pad, 1);
	while (c->fill != 56) md5_update(c, &zero, 1);
	for (int i = 0; i < 8; i++) {
		uint8_t b = (uint8_t)(bits >> (8 * i));
		md5_update(c, &b, 1);
	}
	for (int i = 0; i < 4; i++) {
		out[i * 4]     = (uint8_t)(c->h[i]);
		out[i * 4 + 1] = (uint8_t)(c->h[i] >> 8);
		out[i * 4 + 2] = (uint8_t)(c->h[i] >> 16);
		out[i * 4 + 3] = (uint8_t)(c->h[i] >> 24);
	}
}

static uint32_t PasswordKey(const char *pw)
{
	MD5_CTX c;
	uint8_t d[16];
	char hex[33];
	uint32_t key = 0;

	if (!pw || !*pw) return 0;
	md5_init(&c);
	md5_update(&c, pw, strlen(pw));
	md5_final(&c, d);
	for (int i = 0; i < 16; i++) snprintf(hex + i * 2, 3, "%02x", d[i]);
	for (int i = 0; i < 32; i++) key += (uint8_t)hex[i];
	return key;
}

/* ------------------------------------------------------------------ */
/* bit helpers                                                         */
/* ------------------------------------------------------------------ */

/* LSB-first bit reader, same as the game's ReadBitLenInteger. */
static uint64_t ReadBits(const uint8_t *buf, uint64_t bitoff, uint32_t n)
{
	uint64_t v = 0;
	for (uint32_t i = 0; i < n; i++)
		v |= (uint64_t)((buf[(bitoff + i) >> 3] >> ((bitoff + i) & 7)) & 1) << i;
	return v;
}

static uint32_t le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint32_t rd32(const uint8_t *p, size_t avail)
{
	uint32_t v = 0;
	for (size_t i = 0; i < 4 && i < avail; i++)
		v |= (uint32_t)p[i] << (8 * i);
	return v;
}

static uint32_t rd16(const uint8_t *p, size_t avail)
{
	uint32_t v = 0;
	for (size_t i = 0; i < 2 && i < avail; i++)
		v |= (uint32_t)p[i] << (8 * i);
	return v;
}

/* 64-bit name hash, libgcloud.so sub_2E5B90 + sub_2EF5F8. */
static uint64_t NameHash(const char *name)
{
	size_t len = strlen(name);
	uint8_t *tmp = (uint8_t *)malloc(len ? len : 1);
	uint32_t r4, r5, r6;
	size_t i = 0, n = len;

	if (!tmp) return 0;
	for (size_t k = 0; k < len; k++) {
		uint8_t c = (uint8_t)name[k];
		if (c >= 'A' && c <= 'Z') c += 0x20;
		else if (c == '/') c = '\\';
		tmp[k] = c;
	}

	r4 = 0xDEADBEEFu + (uint32_t)n;
	r5 = 2u + r4;
	r6 = 1u + r5;
	r4 = r5;

	while (n > 12) {
		uint32_t k1 = le32(tmp + i);
		uint32_t k2 = le32(tmp + i + 4);
		uint32_t k3 = le32(tmp + i + 8);
		i += 12; n -= 12;

		r5 += k1;
		r4 += k2;
		r6 += k3;
		r5 = (r5 - r6) ^ rol32(r6, 4);      /* ROR 28 */
		r6 += r4;
		r4 = (r4 - r5) ^ rol32(r5, 6);      /* ROR 26 */
		r5 += r6;
		r6 = (r6 - r4) ^ rol32(r4, 8);      /* ROR 24 */
		r4 += r5;
		r5 = (r5 - r6) ^ rol32(r6, 16);     /* ROR 16 */
		r6 += r4;
		r4 = (r4 - r5) ^ rol32(r5, 19);     /* ROR 13 */
		r5 += r6;
		r6 = (r6 - r4) ^ rol32(r4, 4);      /* ROR 28 */
		r4 += r5;
	}

	{
		const uint8_t *t = tmp + i;
		uint32_t k1;

		if (n == 0) {
			free(tmp);
			return ((uint64_t)r4 << 32) + r6 | 0x8000000000000000ULL;
		}

		if (n >= 4)      k1 = rd32(t, n);
		else if (n == 3) k1 = rd32(t, 3) & 0xFFFFFFu;
		else if (n == 2) k1 = rd16(t, 2);
		else             k1 = t[0];

		if (n >= 5) {
			uint32_t v;
			if (n == 5)       v = t[4];
			else if (n == 6)  v = rd16(t + 4, 2);
			else if (n == 7)  v = rd32(t + 4, 3) & 0xFFFFFFu;
			else              v = rd32(t + 4, n - 4);
			r4 += v;
		}
		if (n >= 9) {
			uint32_t v;
			if (n == 9)       v = t[8];
			else if (n == 10) v = rd16(t + 8, 2);
			else if (n == 11) v = rd32(t + 8, 3) & 0xFFFFFFu;
			else              v = rd32(t + 8, n - 8);
			r6 += v;
		}
		r5 += k1;

		{
			uint32_t r1;
			r6 = (r6 ^ r4) - rol32(r4, 14);   /* ROR 18 */
			r5 = (r5 ^ r6) - rol32(r6, 11);   /* ROR 21 */
			r4 = r4 ^ r5;
			r1 = r4 - rol32(r5, 25);          /* ROR 7  */
			r6 = (r6 ^ r1) - rol32(r1, 16);   /* ROR 16 */
			r5 = (r5 ^ r6) - rol32(r6, 4);    /* ROR 28 */
			r4 = (r5 ^ r1) - rol32(r5, 14);   /* ROR 18 */
			r6 = (r6 ^ r4) - rol32(r4, 24);   /* ROR 8  */
		}
	}

	free(tmp);
	return ((uint64_t)r4 << 32) + r6 | 0x8000000000000000ULL;
}

/* ------------------------------------------------------------------ */
/* archive                                                             */
/* ------------------------------------------------------------------ */

typedef struct {
	FILE *fp;
	uint64_t FileSize;

	IFSHeader hdr;
	IFSHetTable het;
	IFSBetTable bet;

	uint8_t *het_presence;
	uint8_t *het_index;
	uint8_t *bet_entries;
	uint8_t *bet_hashes;

	uint32_t SectorSize;
	uint32_t HetIndexStride;
	uint32_t HetIndexWidth;
	uint64_t BetEntriesSize;
	uint64_t BetHashesSize;
} IfsArchive;

static void ifs_close(IfsArchive *a)
{
	if (!a) return;
	if (a->fp) fclose(a->fp);
	free(a->het_presence);
	free(a->het_index);
	free(a->bet_entries);
	free(a->bet_hashes);
	memset(a, 0, sizeof(*a));
}

static int ifs_read_at(IfsArchive *a, uint64_t off, void *buf, size_t n)
{
	if (FSEEK64(a->fp, off) != 0) return -1;
	return fread(buf, 1, n, a->fp) == n ? 0 : -1;
}

static int ifs_load_table(IfsArchive *a, uint64_t pos, uint64_t size,
                          uint32_t magic, uint32_t key, uint8_t **out, uint32_t *outlen)
{
	IFSSubHeader sh;
	uint8_t *body;
	uint32_t bodylen;

	if (size < sizeof(sh)) return -1;
	if (ifs_read_at(a, pos, &sh, sizeof(sh)) != 0) return -1;
	if (sh.Magic != magic) {
		fprintf(stderr, "bad table magic at 0x%llx: 0x%08X (want 0x%08X)\n",
		        (unsigned long long)pos, sh.Magic, magic);
		return -1;
	}
	bodylen = sh.DataSize;
	if (bodylen == 0 || (uint64_t)bodylen + sizeof(sh) > size) {
		fprintf(stderr, "bad table size at 0x%llx: %u > %llu\n",
		        (unsigned long long)pos, bodylen, (unsigned long long)size);
		return -1;
	}
	body = (uint8_t *)malloc(bodylen);
	if (!body) return -1;
	if (ifs_read_at(a, pos + sizeof(sh), body, bodylen) != 0) {
		free(body);
		return -1;
	}
	DecryptIFSBlock((uint32_t *)body, bodylen / 4, key);
	*out = body;
	*outlen = bodylen;
	return 0;
}

static int ifs_open(IfsArchive *a, const char *path, const char *password)
{
	uint8_t *het = NULL, *bet = NULL;
	uint32_t hetlen = 0, betlen = 0;
	uint32_t het_key = 0xC3AF3770u, bet_key = 0xEC83B3A3u;
	uint64_t tablesz;

	memset(a, 0, sizeof(*a));
	a->fp = fopen(path, "rb");
	if (!a->fp) { perror(path); return -1; }
	if (FSEEK_END(a->fp) != 0) goto fail;
	a->FileSize = (uint64_t)FTELL64(a->fp);

	if (ifs_read_at(a, 0, &a->hdr, sizeof(a->hdr)) != 0) goto fail;
	if (a->hdr.Magic != NIFS_MAGIC) {
		fprintf(stderr, "%s: not a nifs archive (magic 0x%08X)\n", path, a->hdr.Magic);
		goto fail;
	}
	if (a->hdr.SectorSize > 16) {
		fprintf(stderr, "%s: bad sector shift %u\n", path, a->hdr.SectorSize);
		goto fail;
	}
	a->SectorSize = 512u << a->hdr.SectorSize;

	if (password && *password)
		het_key = bet_key = PasswordKey(password);

	/* HET */
	tablesz = a->hdr.HetTableSize;
	if (tablesz == 0 || tablesz > (1u << 28)) { fprintf(stderr, "bad HET size\n"); goto fail; }
	if (ifs_load_table(a, a->hdr.HetTablePos, tablesz, HET_MAGIC, het_key, &het, &hetlen) != 0) goto fail;
	if (hetlen < sizeof(IFSHetTable)) goto fail;
	memcpy(&a->het, het, sizeof(a->het));
	if (a->het.TableSize != hetlen) {
		fprintf(stderr, "HET TableSize mismatch: %u != %u\n", a->het.TableSize, hetlen);
		goto fail;
	}
	if ((uint64_t)a->het.HashTableSize + a->het.BlockTableSize + sizeof(IFSHetTable) != hetlen) {
		fprintf(stderr, "HET layout mismatch: %u + %u + %zu != %u\n",
		        a->het.HashTableSize, a->het.BlockTableSize, sizeof(IFSHetTable), hetlen);
		goto fail;
	}
	a->het_presence = (uint8_t *)malloc(a->het.HashTableSize);
	a->het_index = (uint8_t *)malloc(a->het.BlockTableSize);
	if (!a->het_presence || !a->het_index) goto fail;
	memcpy(a->het_presence, het + sizeof(IFSHetTable), a->het.HashTableSize);
	memcpy(a->het_index, het + sizeof(IFSHetTable) + a->het.HashTableSize, a->het.BlockTableSize);
	free(het); het = NULL;

	/* HET index geometry, as in the client:
	 *   stride = IndexSizeTotal, width = ceil(log2(HET.EntryCount)) */
	a->HetIndexStride = a->het.IndexSizeTotal ? a->het.IndexSizeTotal : 16;
	{
		uint32_t w = 0;
		while (w < 32 && ((uint64_t)1 << w) < a->het.EntryCount) w++;
		a->HetIndexWidth = w ? w : 1;
	}

	/* BET */
	tablesz = a->hdr.BetTableSize;
	if (tablesz == 0 || tablesz > (1u << 28)) { fprintf(stderr, "bad BET size\n"); goto fail; }
	if (ifs_load_table(a, a->hdr.BetTablePos, tablesz, BET_MAGIC, bet_key, &bet, &betlen) != 0) goto fail;
	if (betlen < sizeof(IFSBetTable)) goto fail;
	memcpy(&a->bet, bet, sizeof(a->bet));
	if (a->bet.TableSize != betlen) {
		fprintf(stderr, "BET TableSize mismatch: %u != %u\n", a->bet.TableSize, betlen);
		goto fail;
	}
	a->BetEntriesSize = ((uint64_t)a->bet.TableEntrySize * a->bet.EntryCount + 7) / 8;
	a->BetHashesSize = ((uint64_t)a->bet.HashSize * a->bet.EntryCount + 7) / 8;
	if (a->bet.HashArraySize && a->bet.HashArraySize > a->BetHashesSize)
		a->BetHashesSize = a->bet.HashArraySize;
	if (sizeof(IFSBetTable) + a->BetEntriesSize + a->BetHashesSize > betlen) {
		fprintf(stderr, "BET layout overflow\n");
		goto fail;
	}
	a->bet_entries = (uint8_t *)malloc(a->BetEntriesSize ? a->BetEntriesSize : 1);
	a->bet_hashes = (uint8_t *)malloc(a->BetHashesSize ? a->BetHashesSize : 1);
	if (!a->bet_entries || !a->bet_hashes) goto fail;
	memcpy(a->bet_entries, bet + sizeof(IFSBetTable), a->BetEntriesSize);
	memcpy(a->bet_hashes, bet + sizeof(IFSBetTable) + a->BetEntriesSize, a->BetHashesSize);
	free(bet);
	return 0;

fail:
	free(het);
	free(bet);
	ifs_close(a);
	return -1;
}

static int ifs_entry(IfsArchive *a, uint32_t idx, IFSEntry *e)
{
	uint64_t base, bits;

	if (idx >= a->bet.EntryCount) return -1;
	base = (uint64_t)idx * a->bet.TableEntrySize;
	bits = a->BetEntriesSize * 8;
	if (base + a->bet.BitIndexFilePos + a->bet.BitCountFilePos > bits ||
	    base + a->bet.BitIndexFileSize + a->bet.BitCountFileSize > bits ||
	    base + a->bet.BitIndexCmpSize + a->bet.BitCountCmpSize > bits ||
	    base + a->bet.BitIndexFlagPos + a->bet.BitCountFlagSize > bits)
		return -1;
	if (a->bet.ExtraBitCount &&
	    base + a->bet.ExtraBitIndex + a->bet.ExtraBitCount > bits)
		return -1;

	memset(e, 0, sizeof(*e));
	e->Index = idx;
	e->FilePos = (uint32_t)ReadBits(a->bet_entries, base + a->bet.BitIndexFilePos, a->bet.BitCountFilePos);
	e->FileSize = (uint32_t)ReadBits(a->bet_entries, base + a->bet.BitIndexFileSize, a->bet.BitCountFileSize);
	e->CmpSize = (uint32_t)ReadBits(a->bet_entries, base + a->bet.BitIndexCmpSize, a->bet.BitCountCmpSize);
	e->Flags = (uint32_t)ReadBits(a->bet_entries, base + a->bet.BitIndexFlagPos, a->bet.BitCountFlagSize);
	if (a->bet.ExtraBitCount)
		e->Extra = ReadBits(a->bet_entries, base + a->bet.ExtraBitIndex, a->bet.ExtraBitCount);
	return 0;
}

static int64_t ifs_find(IfsArchive *a, const char *name)
{
	uint64_t h = NameHash(name);
	uint32_t top = (uint32_t)(h >> 56);
	uint32_t slots = a->het.HashTableSize;
	uint32_t slot, start;

	if (!slots) return -1;
	slot = (uint32_t)(h % slots);
	start = slot;

	do {
		if (!a->het_presence[slot]) return -1;
		if (a->het_presence[slot] == top) {
			uint32_t idx = (uint32_t)ReadBits(a->het_index,
			                                 (uint64_t)slot * a->HetIndexStride,
			                                 a->HetIndexWidth);
			if (idx < a->bet.EntryCount) {
				uint64_t stored = ReadBits(a->bet_hashes,
				                           (uint64_t)idx * a->bet.HashSize,
				                           a->bet.HashSize)
				                | ((uint64_t)a->het_presence[slot] << 56);
				if (stored == h) return (int64_t)idx;
			}
		}
		slot = (slot + 1) % slots;
	} while (slot != start);
	return -1;
}

/* ------------------------------------------------------------------ */
/* decompression                                                       */
/* ------------------------------------------------------------------ */

static int zlib_inflate(const uint8_t *in, size_t inlen, uint8_t *out, size_t outcap, size_t *outlen)
{
	z_stream z;
	int r;

	memset(&z, 0, sizeof(z));
	if (inflateInit(&z) != Z_OK) return -1;
	z.next_in = (Bytef *)in;
	z.avail_in = (uInt)inlen;
	z.next_out = out;
	z.avail_out = (uInt)outcap;
	r = inflate(&z, Z_FINISH);
	*outlen = z.total_out;
	inflateEnd(&z);
	return (r == Z_STREAM_END) ? 0 : -1;
}

#ifdef HAVE_BZIP2
static int bz2_inflate(const uint8_t *in, size_t inlen, uint8_t *out, size_t outcap, size_t *outlen)
{
	bz_stream b;
	int r;

	memset(&b, 0, sizeof(b));
	if (BZ2_bzDecompressInit(&b, 0, 0) != BZ_OK) return -1;
	b.next_in = (char *)in;
	b.avail_in = (unsigned int)inlen;
	b.next_out = (char *)out;
	b.avail_out = (unsigned int)outcap;
	r = BZ2_bzDecompress(&b);
	*outlen = b.total_out_lo32;
	BZ2_bzDecompressEnd(&b);
	return (r == BZ_STREAM_END) ? 0 : -1;
}
#endif

#ifdef HAVE_LZMA
static int lzma_inflate(const uint8_t *in, size_t inlen, uint8_t *out, size_t outcap, size_t *outlen)
{
	lzma_stream s = LZMA_STREAM_INIT;
	lzma_filter filters[2];
	lzma_options_lzma opt;
	uint32_t dict;
	int r;

	if (inlen < 14 || in[0] != 0) return -1;
	dict = le32(in + 2);
	if (lzma_lzma_preset(&opt, 6)) return -1;
	opt.dict_size = dict < 4096 ? 4096 : dict;
	opt.lc = in[1] % 9;
	opt.lp = (in[1] / 9) % 5;
	opt.pb = in[1] / 45;
	filters[0].id = LZMA_FILTER_LZMA1;
	filters[0].options = &opt;
	filters[1].id = LZMA_VLI_UNKNOWN;
	filters[1].options = NULL;

	if (lzma_raw_decoder(&s, filters) != LZMA_OK) return -1;
	s.next_in = in + 14;
	s.avail_in = inlen - 14;
	s.next_out = out;
	s.avail_out = outcap;
	r = lzma_code(&s, LZMA_FINISH);
	*outlen = (size_t)s.total_out;
	lzma_end(&s);
	return (r == LZMA_STREAM_END) ? 0 : -1;
}
#endif

/*
 * Sector payload: first byte is the compression mask, only when the sector
 * is actually compressed (the caller checks the size).
 */
static int decompress_block(const uint8_t *in, size_t inlen, uint8_t *out, size_t outcap, size_t *outlen)
{
	uint8_t mask;
	const uint8_t *p;
	size_t n;

	if (inlen < 1) return -1;
	mask = in[0];
	p = in + 1;
	n = inlen - 1;

	if (mask == 0x00) {
		if (n > outcap) return -1;
		memcpy(out, p, n);
		*outlen = n;
		return 0;
	}
	if (mask == 0x20) {
#ifdef HAVE_LZMA
		return lzma_inflate(in, inlen, out, outcap, outlen);
#else
		fprintf(stderr, "LZMA sector: rebuild with -DHAVE_LZMA -llzma\n");
		return -1;
#endif
	}
	if (mask == 0x02)
		return zlib_inflate(p, n, out, outcap, outlen);

	if (mask & 0x10) {
#ifdef HAVE_BZIP2
		if (mask & 0x02) {
			uint8_t *tmp = (uint8_t *)malloc(outcap);
			size_t tmplen = 0;
			int rc;
			if (!tmp) return -1;
			rc = bz2_inflate(p, n, tmp, outcap, &tmplen);
			if (rc == 0) rc = zlib_inflate(tmp, tmplen, out, outcap, outlen);
			free(tmp);
			return rc;
		}
		return bz2_inflate(p, n, out, outcap, outlen);
#else
		fprintf(stderr, "bzip2 sector: rebuild with -DHAVE_BZIP2 -lbz2\n");
		return -1;
#endif
	}
	fprintf(stderr, "unknown compression mask 0x%02X\n", mask);
	return -1;
}

/* ------------------------------------------------------------------ */
/* extraction                                                          */
/* ------------------------------------------------------------------ */

/* Recover the key of an encrypted sector offset table (sub_2E5CFC). */
static uint32_t RecoverSectorKey(const uint8_t *ct, uint32_t table_size, uint32_t sector_size)
{
	uint32_t c0 = le32(ct);

	for (uint32_t i = 0; i < 256; i++) {
		uint32_t k = (c0 ^ table_size) + 0x11111112u - IFSEncryptionTable[0x400 + i];
		uint8_t tmp[16];
		uint32_t d0, d1;

		if ((k & 0xFF) != i) continue;
		memcpy(tmp, ct, 16);
		DecryptIFSBlock((uint32_t *)tmp, 4, k);
		d0 = le32(tmp);
		d1 = le32(tmp + 4);
		if (d0 == table_size && d1 > d0 && d1 - d0 <= sector_size)
			return k;
	}
	return 0;
}

static const char *base_name(const char *path)
{
	const char *a = strrchr(path, '/');
	const char *b = strrchr(path, '\\');
	const char *p = a > b ? a : b;
	return p ? p + 1 : path;
}

typedef int (*write_fn)(void *ctx, const uint8_t *data, size_t len);

static int extract_entry(IfsArchive *a, const IFSEntry *e, const char *name,
                         write_fn wr, void *ctx, uint64_t *written)
{
	uint8_t *raw = NULL, *dec = NULL;
	uint32_t *offs = NULL;
	uint32_t nsect, key = 0, table_size;
	int rc = -1;

	*written = 0;
	if (!(e->Flags & MPQ_FILE_EXISTS)) return -1;
	if (e->FileSize == 0) return 0;

	if (e->CmpSize == 0 || (uint64_t)e->FilePos + e->CmpSize > a->FileSize) {
		fprintf(stderr, "entry %u: bad range pos=%u size=%u\n", e->Index, e->FilePos, e->CmpSize);
		return -1;
	}
	raw = (uint8_t *)malloc(e->CmpSize);
	if (!raw) return -1;
	if (ifs_read_at(a, e->FilePos, raw, e->CmpSize) != 0) {
		fprintf(stderr, "entry %u: read failed\n", e->Index);
		goto done;
	}

	if (!(e->Flags & 0xFF00)) {
		if (e->FileSize > e->CmpSize) {
			fprintf(stderr, "entry %u: stored size mismatch\n", e->Index);
			goto done;
		}
		if (wr(ctx, raw, e->FileSize) != 0) goto done;
		*written = e->FileSize;
		rc = 0;
		goto done;
	}

	nsect = (e->FileSize + a->SectorSize - 1) / a->SectorSize;
	table_size = 4 * (nsect + 1) + ((e->Flags & MPQ_FILE_SECTOR_CRC) ? 4 : 0);
	if (table_size > e->CmpSize) {
		fprintf(stderr, "entry %u: sector table (%u) > csize (%u)\n", e->Index, table_size, e->CmpSize);
		goto done;
	}

	offs = (uint32_t *)malloc((size_t)table_size + 16);
	dec = (uint8_t *)malloc(a->SectorSize);
	if (!offs || !dec) goto done;
	memset(offs, 0, (size_t)table_size + 16);
	memcpy(offs, raw, table_size);

	if (e->Flags & MPQ_FILE_ENCRYPTED) {
		key = HashString(base_name(name), 0x300);
		if (e->Flags & MPQ_FILE_FIX_KEY)
			key = (key + e->FilePos) ^ e->FileSize;
		if (le32((uint8_t *)offs) != table_size) {
			uint32_t k = RecoverSectorKey((uint8_t *)offs, table_size, a->SectorSize);
			if (!k && key) k = key - 1;
			if (!k) { fprintf(stderr, "entry %u: cannot recover sector key\n", e->Index); goto done; }
			DecryptIFSBlock(offs, table_size / 4, k);
		}
	}

	for (uint32_t i = 0; i < nsect; i++) {
		uint32_t start = offs[i], end = offs[i + 1];
		uint32_t want = e->FileSize - i * a->SectorSize;
		size_t got = 0;
		uint8_t *blob;

		if (want > a->SectorSize) want = a->SectorSize;
		if (end < start || end > e->CmpSize) {
			fprintf(stderr, "entry %u sector %u: bad offsets %u..%u\n", e->Index, i, start, end);
			goto done;
		}
		blob = raw + start;
		if (e->Flags & MPQ_FILE_ENCRYPTED)
			DecryptIFSBlock((uint32_t *)blob, (end - start) / 4, key + i);

		if (end - start >= want) {
			if (wr(ctx, blob, want) != 0) goto done;
			*written += want;
		} else {
			if (decompress_block(blob, end - start, dec, a->SectorSize, &got) != 0) {
				fprintf(stderr, "entry %u sector %u: decompress failed (%u -> %u)\n",
				        e->Index, i, end - start, want);
				goto done;
			}
			if (got > want) got = want;
			if (wr(ctx, dec, got) != 0) goto done;
			*written += got;
		}
	}

	rc = 0;
done:
	free(raw);
	free(offs);
	free(dec);
	return rc;
}

/* memory sink (used for the embedded listfile) */
typedef struct {
	uint8_t *data;
	size_t len, cap;
} membuf;

static int membuf_write(void *ctx, const uint8_t *data, size_t len)
{
	membuf *m = (membuf *)ctx;
	if (m->len + len > m->cap) {
		size_t cap = m->cap ? m->cap : 65536;
		while (cap < m->len + len) cap *= 2;
		uint8_t *p = (uint8_t *)realloc(m->data, cap);
		if (!p) return -1;
		m->data = p;
		m->cap = cap;
	}
	memcpy(m->data + m->len, data, len);
	m->len += len;
	return 0;
}

static int file_write(void *ctx, const uint8_t *data, size_t len)
{
	return fwrite(data, 1, len, (FILE *)ctx) == len ? 0 : -1;
}

static int stdout_write(void *ctx, const uint8_t *data, size_t len)
{
	(void)ctx;
	return fwrite(data, 1, len, stdout) == len ? 0 : -1;
}

static uint64_t g_discard;

static int discard_write(void *ctx, const uint8_t *data, size_t len)
{
	(void)ctx; (void)data;
	g_discard += len;
	return 0;
}

static int mkdir_p(const char *path)
{
	char tmp[4096];
	size_t n, start = 1;
	struct stat st;

	if (!path || !*path) return -1;
	n = strlen(path);
	if (n >= sizeof(tmp)) return -1;
	memcpy(tmp, path, n + 1);

#if defined(_WIN32)
	if (n >= 2 && tmp[1] == ':') start = 3;   /* skip "C:" */
#endif
	for (size_t i = start; i <= n; i++) {
		if (tmp[i] == '/' || tmp[i] == '\\' || tmp[i] == 0) {
			char c = tmp[i];
			tmp[i] = 0;
			if (*tmp && MKDIR(tmp) != 0 && errno != EEXIST) {
				if (stat(tmp, &st) != 0) { tmp[i] = c; return -1; }
			}
			tmp[i] = c;
		}
	}
	return 0;
}

static void mkdir_parent(const char *path)
{
	char tmp[8192];
	char *slash;

	snprintf(tmp, sizeof(tmp), "%s", path);
	slash = strrchr(tmp, '/');
	if (!slash) slash = strrchr(tmp, '\\');
	if (slash) { *slash = 0; if (*tmp) mkdir_p(tmp); }
}

static int is_safe_name(const char *name)
{
	if (!name || !*name) return 0;
	if (name[0] == '/' || name[0] == '\\') return 0;
	if (strstr(name, "..")) return 0;
	return 1;
}

static void normalize_name(char *s)
{
	for (; *s; s++) if (*s == '\\') *s = '/';
}

static char *xstrndup(const char *s, size_t n)
{
	char *p = (char *)malloc(n + 1);
	if (!p) return NULL;
	memcpy(p, s, n);
	p[n] = 0;
	return p;
}

/* ------------------------------------------------------------------ */
/* CLI                                                                 */
/* ------------------------------------------------------------------ */

static void usage(const char *prog)
{
	printf(
		"Tencent NIFS (.ifs) unpacker\n"
		"\n"
		"Usage: %s [options] <archive.ifs> [output_dir]\n"
		"\n"
		"Options:\n"
		"  -p, --password <str>  archive password (rarely used)\n"
		"  -l, --listfile <file> external name list (one path per line)\n"
		"  -n, --no-listfile     ignore the embedded (listfile)\n"
		"  -t, --test            verify extraction, do not write files\n"
		"  -L, --list            list entries\n"
		"  -e, --extract <path>  extract one entry to stdout\n"
		"  -v, --verbose         print every file\n"
		"  -h, --help            this help\n"
		"\n"
		"Default output_dir: ./nifs\n", prog);
}

/* Fill names[] (indexed by entry) from an external listfile. */
static char **load_listfile(IfsArchive *a, const char *path, uint32_t *named)
{
	FILE *f = fopen(path, "rb");
	char line[4096];
	char **names;

	if (!f) { perror(path); return NULL; }
	names = (char **)calloc(a->bet.EntryCount, sizeof(char *));
	if (!names) { fclose(f); return NULL; }

	while (fgets(line, sizeof(line), f)) {
		size_t len = strlen(line);
		int64_t idx;

		while (len && (line[len - 1] == '\n' || line[len - 1] == '\r')) line[--len] = 0;
		if (!len) continue;
		idx = ifs_find(a, line);
		if (idx < 0 || (uint32_t)idx >= a->bet.EntryCount) continue;
		if (!names[idx]) { names[idx] = xstrndup(line, len); (*named)++; }
	}
	fclose(f);
	return names;
}

int main(int argc, char **argv)
{
	const char *archive_path = NULL, *outdir = "nifs";
	const char *password = NULL, *listfile_path = NULL, *single = NULL;
	int opt_test = 0, opt_list = 0, opt_verbose = 0, opt_no_listfile = 0;
	int only_named = 0;
	IfsArchive *a;
	char **names = NULL;
	uint32_t named = 0;
	int64_t listfile_idx = -1;
	uint64_t total_bytes = 0, n_ok = 0, n_err = 0;
	clock_t t0;

	for (int i = 1; i < argc; i++) {
		const char *s = argv[i];
		if (!strcmp(s, "-h") || !strcmp(s, "--help")) { usage(argv[0]); return 0; }
		else if (!strcmp(s, "-p") || !strcmp(s, "--password")) { if (++i < argc) password = argv[i]; }
		else if (!strcmp(s, "-l") || !strcmp(s, "--listfile")) { if (++i < argc) listfile_path = argv[i]; }
		else if (!strcmp(s, "-n") || !strcmp(s, "--no-listfile")) opt_no_listfile = 1;
		else if (!strcmp(s, "-t") || !strcmp(s, "--test")) opt_test = 1;
		else if (!strcmp(s, "-L") || !strcmp(s, "--list")) opt_list = 1;
		else if (!strcmp(s, "-e") || !strcmp(s, "--extract")) { if (++i < argc) single = argv[i]; }
		else if (!strcmp(s, "-v") || !strcmp(s, "--verbose")) opt_verbose = 1;
		else if (!strcmp(s, "--hash")) {
			if (++i < argc) {
				BuildIFSEncryptionTable();
				printf("%016llx\n", (unsigned long long)NameHash(argv[i]));
				return 0;
			}
		}
		else if (s[0] == '-') { fprintf(stderr, "unknown option %s\n", s); usage(argv[0]); return 1; }
		else if (!archive_path) archive_path = s;
		else outdir = s;
	}

	if (!archive_path) { usage(argv[0]); return 1; }

	BuildIFSEncryptionTable();

	a = (IfsArchive *)malloc(sizeof(*a));
	if (!a) return 1;
	if (ifs_open(a, archive_path, password) != 0) { free(a); return 1; }

	fprintf(stderr, "archive : %s\n", archive_path);
	fprintf(stderr, "entries : %u\n", a->bet.EntryCount);
	fprintf(stderr, "sector  : %u bytes\n", a->SectorSize);
	fprintf(stderr, "het     : %u slots / bet: %u entries\n", a->het.HashTableSize, a->bet.EntryCount);

	if (single) {
		int64_t idx = ifs_find(a, single);
		IFSEntry e;
		uint64_t w = 0;

#if defined(_WIN32)
		_setmode(_fileno(stdout), _O_BINARY);
#endif
		if (idx < 0) { fprintf(stderr, "not found: %s\n", single); ifs_close(a); free(a); return 1; }
		ifs_entry(a, (uint32_t)idx, &e);
		if (extract_entry(a, &e, single, stdout_write, NULL, &w) != 0) {
			fprintf(stderr, "extract failed\n"); ifs_close(a); free(a); return 1;
		}
		fflush(stdout);
		fprintf(stderr, "extracted %llu bytes\n", (unsigned long long)w);
		ifs_close(a); free(a); return 0;
	}

	if (opt_list) {
		for (uint32_t i = 0; i < a->bet.EntryCount; i++) {
			IFSEntry e;
			ifs_entry(a, i, &e);
			printf("%6u  %08X  %10u %10u  %016llx\n",
			       i, e.Flags, e.FileSize, e.CmpSize, (unsigned long long)e.Extra);
		}
		ifs_close(a); free(a); return 0;
	}

	/* names: external list > embedded (listfile) > index */
	listfile_idx = ifs_find(a, "(listfile)");
	if (listfile_path) {
		names = load_listfile(a, listfile_path, &named);
		only_named = 1;
		printf("names   : %u (from %s)\n", named, listfile_path);
	} else if (!opt_no_listfile) {
		if (listfile_idx >= 0) {
			IFSEntry e;
			membuf mb = {0};
			uint64_t w = 0;

			ifs_entry(a, (uint32_t)listfile_idx, &e);
			if (extract_entry(a, &e, "(listfile)", membuf_write, &mb, &w) == 0) {
				char *p = (char *)mb.data;
				size_t i = 0;
				char **tmp = (char **)calloc(a->bet.EntryCount, sizeof(char *));

				if (tmp) {
					while (i < mb.len) {
						size_t j = i;
						char *nm;
						while (j < mb.len && p[j] != '\n' && p[j] != '\r') j++;
						if (j > i && (nm = xstrndup(p + i, j - i)) != NULL) {
							int64_t k = ifs_find(a, nm);
							if (k >= 0 && (uint32_t)k < a->bet.EntryCount && !tmp[k]) {
								tmp[k] = nm;
								named++;
							} else {
								free(nm);
							}
						}
						while (j < mb.len && (p[j] == '\n' || p[j] == '\r')) j++;
						i = j;
					}
					names = tmp;
					printf("names   : %u (embedded listfile)\n", named);
				}
			}
			free(mb.data);
		}
		if (!names) printf("names   : none (index naming)\n");
	}

	t0 = clock();
	if (!opt_test) mkdir_p(outdir);

	for (uint32_t i = 0; i < a->bet.EntryCount; i++) {
		IFSEntry e;
		const char *nm;
		char path[8192];
		FILE *fp = NULL;
		write_fn wr;
		void *wctx;
		uint64_t w = 0;

		if (ifs_entry(a, i, &e) != 0) continue;
		if (!(e.Flags & MPQ_FILE_EXISTS)) continue;

		nm = names ? names[i] : NULL;
		if (!nm) {
			if (only_named)
				continue;
			if ((int64_t)i == listfile_idx)
				nm = "(listfile)";
		}
		if (!nm || !is_safe_name(nm)) {
			if (e.FileSize == 0 || (e.Flags & MPQ_FILE_DELETE)) continue;
			snprintf(path, sizeof(path), "%s/%06u.bin", outdir, i);
			nm = NULL;
		} else {
			snprintf(path, sizeof(path), "%s/%s", outdir, nm);
			normalize_name(path + strlen(outdir) + 1);
		}

		if (e.FileSize == 0 || (e.Flags & MPQ_FILE_DELETE)) {
			if (!opt_test) mkdir_p(path);
			continue;
		}

		if (opt_test) {
			wr = discard_write;
			wctx = NULL;
		} else {
			mkdir_parent(path);
			fp = fopen(path, "wb");
			if (!fp) { perror(path); n_err++; continue; }
			wr = file_write;
			wctx = fp;
		}

		if (opt_verbose) printf("%s\n", path);
		if (extract_entry(a, &e, nm ? nm : base_name(path), wr, wctx, &w) == 0) {
			total_bytes += w;
			n_ok++;
		} else {
			n_err++;
			if (fp) { fclose(fp); fp = NULL; remove(path); }
		}
		if (fp) fclose(fp);
	}

	printf("done    : %llu ok, %llu failed, %llu bytes in %.2fs\n",
	       (unsigned long long)n_ok, (unsigned long long)n_err,
	       (unsigned long long)total_bytes,
	       (double)(clock() - t0) / CLOCKS_PER_SEC);

	ifs_close(a);
	if (names) {
		for (uint32_t i = 0; i < a->bet.EntryCount; i++) free(names[i]);
		free(names);
	}
	free(a);
	return n_err ? 2 : 0;
}
