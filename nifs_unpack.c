/*
 * nifs_unpack.c -- Tencent NIFS (.ifs) archive extractor
 *
 * Based on halloweeks/ifs-unpacker (pubg_nifs_unpack.c), rewritten for the
 * NIFS variant used by the game "狐妖小红娘" (Unity 2017.4.28f1).
 *
 * See docs/NIFS.md for the format notes.
 *
 * Build:
 *   cc -O2 -o nifs_unpack nifs_unpack.c nifs_common.c -lz
 *   optional: -DHAVE_BZIP2 -lbz2   (mask 0x10 / 0x12)
 *             -DHAVE_LZMA  -llzma  (mask 0x20)
 *
 * The extractor writes a sidecar manifest (NIFS_MANIFEST_NAME) into the output
 * directory. nifs_pack uses it to rebuild the archive without the original.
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

#include "nifs_common.h"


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

/*
 * Sidecar manifest, consumed by nifs_pack:
 *   NIFS1\t<sector_shift>
 *   <index>\t<flags>\t<extra>\t<name>
 * Names are stored with '/' separators (the on-disk form).
 */
static int write_manifest(IfsArchive *a, const char *outdir, char **names, int64_t listfile_idx)
{
	char path[8192];
	FILE *f;
	uint32_t count = 0;

	snprintf(path, sizeof(path), "%s/%s", outdir, NIFS_MANIFEST_NAME);
	f = fopen(path, "wb");
	if (!f) { perror(path); return -1; }

	fprintf(f, "NIFS1\t%u\n", a->hdr.SectorSize);
	for (uint32_t i = 0; i < a->bet.EntryCount; i++) {
		IFSEntry e;
		const char *nm = names ? names[i] : NULL;
		char *tmp;

		if (!nm && (int64_t)i == listfile_idx)
			nm = "(listfile)";
		if (!nm) continue;
		if (ifs_entry(a, i, &e) != 0) continue;
		if (!(e.Flags & MPQ_FILE_EXISTS)) continue;

		tmp = xstrndup(nm, strlen(nm));
		if (!tmp) continue;
		normalize_name(tmp);
		if (fprintf(f, "%u\t%u\t%llu\t%s\n", i, e.Flags,
		            (unsigned long long)e.Extra, tmp) < 0) {
			free(tmp);
			fclose(f);
			return -1;
		}
		free(tmp);
		count++;
	}
	fclose(f);
	printf("manifest: %s (%u entries)\n", path, count);
	return 0;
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

	if (!opt_test)
		write_manifest(a, outdir, names, listfile_idx);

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
