/*
 * nifs_pack.c -- build a Tencent NIFS (.ifs) archive from an unpacked tree
 *
 * Companion to nifs_unpack: it reads the directory produced by the unpacker
 * (including the sidecar NIFS_MANIFEST_NAME) and rebuilds the archive from
 * the files on disk. The original archive is not needed.
 *
 * Rebuilt on every run:
 *   - per-file sector offset tables and zlib compression (16 KiB sectors)
 *   - HET table (open addressing, 1-byte fingerprint + 16-bit index)
 *   - BET table (bit-packed entries + 56-bit name hashes)
 *   - the piece MD5 table, its self-hash, the bitmap, and the header MD5s
 *
 * Build:
 *   cc -O2 -o nifs_pack nifs_pack.c nifs_common.c -lz
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#include <sys/stat.h>

#if defined(_WIN32)
#include <direct.h>
#include <io.h>
#define FSEEK64(f, o) _fseeki64((f), (__int64)(o), SEEK_SET)
#define FSEEK_END(f) _fseeki64((f), 0, SEEK_END)
#define FTELL64(f) _ftelli64(f)
#else
#include <unistd.h>
#define FSEEK64(f, o) fseeko((f), (off_t)(o), SEEK_SET)
#define FSEEK_END(f) fseeko((f), 0, SEEK_END)
#define FTELL64(f) ftello(f)
#endif

#include <dirent.h>
#include <zlib.h>

#include "nifs_common.h"

#define HET_KEY 0xC3AF3770u
#define BET_KEY 0xEC83B3A3u

typedef struct {
	char *name;        /* archive path, '/' separators */
	uint32_t flags;
	uint64_t extra;
	int is_dir;
	uint32_t pos;
	uint32_t size;
	uint32_t csize;
} PackEntry;

static uint32_t bits_for(uint32_t v)
{
	uint32_t b = 0;
	while (b < 32 && ((uint64_t)1 << b) < v) b++;
	return b ? b : 1;
}

static void normalize_name(char *s)
{
	for (; *s; s++) if (*s == '\\') *s = '/';
}

static int is_safe_name(const char *name)
{
	if (!name || !*name) return 0;
	if (name[0] == '/' || name[0] == '\\') return 0;
	if (strstr(name, "..")) return 0;
	return 1;
}

/* ------------------------------------------------------------------ */
/* entry list                                                          */
/* ------------------------------------------------------------------ */

static int add_entry(PackEntry **arr, size_t *n, size_t *cap,
                     const char *name, uint32_t flags, uint64_t extra, int is_dir)
{
	if (*n == *cap) {
		size_t nc = *cap ? *cap * 2 : 1024;
		PackEntry *p = (PackEntry *)realloc(*arr, nc * sizeof(PackEntry));
		if (!p) return -1;
		*arr = p;
		*cap = nc;
	}
	(*arr)[*n].name = strdup(name);
	if (!(*arr)[*n].name) return -1;
	(*arr)[*n].flags = flags;
	(*arr)[*n].extra = extra;
	(*arr)[*n].is_dir = is_dir;
	(*arr)[*n].pos = (*arr)[*n].size = (*arr)[*n].csize = 0;
	(*n)++;
	return 0;
}

static int cmp_name(const void *a, const void *b)
{
	return strcmp(((const PackEntry *)a)->name, ((const PackEntry *)b)->name);
}

static int load_manifest(const char *dir, PackEntry **arr, size_t *n, size_t *cap)
{
	char path[8192], line[8192];
	FILE *f;

	snprintf(path, sizeof(path), "%s/%s", dir, NIFS_MANIFEST_NAME);
	f = fopen(path, "rb");
	if (!f) return -1;

	while (fgets(line, sizeof(line), f)) {
		unsigned idx, flags;
		unsigned long long extra;
		char name[8192];
		struct stat st;
		char disk[8192];
		int is_dir;

		if (!strncmp(line, "NIFS1", 5)) continue;
		if (sscanf(line, "%u\t%u\t%llu\t%[^\n]", &idx, &flags, &extra, name) != 4)
			continue;
		while (*name && (name[strlen(name) - 1] == '\r' || name[strlen(name) - 1] == '\n'))
			name[strlen(name) - 1] = 0;
		if (!is_safe_name(name)) continue;
		normalize_name(name);

		snprintf(disk, sizeof(disk), "%s/%s", dir, name);
		if (stat(disk, &st) == 0)
			is_dir = S_ISDIR(st.st_mode);
		else
			is_dir = (flags & MPQ_FILE_DELETE) != 0;

		if (add_entry(arr, n, cap, name, flags, extra, is_dir) != 0) {
			fclose(f);
			return -1;
		}
	}
	fclose(f);
	return 0;
}

/* Recursively add files/dirs not already present (sorted manifest lookup). */
static int walk_tree(const char *root, const char *rel, PackEntry **arr, size_t *n,
                     size_t *cap, PackEntry *known, size_t known_n)
{
	char path[8192];
	DIR *d;
	struct dirent *de;

	if (rel && *rel)
		snprintf(path, sizeof(path), "%s/%s", root, rel);
	else
		snprintf(path, sizeof(path), "%s", root);

	d = opendir(path);
	if (!d) return -1;

	while ((de = readdir(d)) != NULL) {
		char childrel[8192], disk[8192];
		struct stat st;
		int present = 0;

		if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
		if (!strcmp(de->d_name, NIFS_MANIFEST_NAME)) continue;

		if (*rel)
			snprintf(childrel, sizeof(childrel), "%s/%s", rel, de->d_name);
		else
			snprintf(childrel, sizeof(childrel), "%s", de->d_name);
		snprintf(disk, sizeof(disk), "%s/%s", root, childrel);

		if (stat(disk, &st) != 0) continue;

		if (known && known_n) {
			PackEntry key;
			key.name = childrel;
			present = bsearch(&key, known, known_n, sizeof(PackEntry), cmp_name) != NULL;
		}

		if (S_ISDIR(st.st_mode)) {
			if (!present)
				add_entry(arr, n, cap, childrel, MPQ_FILE_EXISTS | MPQ_FILE_DELETE, 0, 1);
			if (walk_tree(root, childrel, arr, n, cap, known, known_n) != 0) {
				closedir(d);
				return -1;
			}
		} else if (S_ISREG(st.st_mode)) {
			if (!present)
				add_entry(arr, n, cap, childrel, MPQ_FILE_EXISTS | MPQ_FILE_COMPRESS, 0, 0);
		}
	}
	closedir(d);
	return 0;
}

/* ------------------------------------------------------------------ */
/* output helpers                                                      */
/* ------------------------------------------------------------------ */

static int write_all(FILE *f, const void *buf, size_t n)
{
	return fwrite(buf, 1, n, f) == n ? 0 : -1;
}

static int write_sectors(FILE *f, const uint8_t *data, size_t size, uint32_t ss,
                         uint32_t *pos_out, uint32_t *csize_out)
{
	uint32_t nsect = (uint32_t)((size + ss - 1) / ss);
	uint32_t table_size = 4 * (nsect + 1);
	uint32_t *offs = (uint32_t *)malloc(table_size ? table_size : 4);
	uint8_t **blobs = (uint8_t **)calloc(nsect ? nsect : 1, sizeof(uint8_t *));
	uint32_t *blens = (uint32_t *)calloc(nsect ? nsect : 1, sizeof(uint32_t));
	uint32_t off = table_size;
	int rc = -1;

	if (!offs || !blobs || !blens) goto done;
	offs[0] = table_size;

	for (uint32_t k = 0; k < nsect; k++) {
		size_t start = (size_t)k * ss;
		size_t len = size - start;
		uLongf cap;
		uint8_t *cbuf;

		if (len > ss) len = ss;
		cap = compressBound((uLong)len);
		cbuf = (uint8_t *)malloc((size_t)cap + 1);
		if (!cbuf) goto done;
		cbuf[0] = 0x02;
		if (compress2(cbuf + 1, &cap, data + start, (uLong)len, 6) == Z_OK && (size_t)cap < len) {
			blobs[k] = cbuf;
			blens[k] = (uint32_t)cap + 1;
		} else {
			free(cbuf);
			blobs[k] = (uint8_t *)(data + start);   /* stored, not owned */
			blens[k] = (uint32_t)len;
		}
		offs[k + 1] = off + blens[k];
		off += blens[k];
	}

	*pos_out = (uint32_t)FTELL64(f);
	if (write_all(f, offs, table_size) != 0) goto done;
	for (uint32_t k = 0; k < nsect; k++)
		if (write_all(f, blobs[k], blens[k]) != 0) goto done;
	*csize_out = off;
	rc = 0;

done:
	for (uint32_t k = 0; k < nsect; k++) {
		if (blobs && blobs[k] && (uint8_t *)blobs[k] != data + (size_t)k * ss)
			free(blobs[k]);
	}
	free(offs);
	free(blobs);
	free(blens);
	return rc;
}

static int read_file(const char *path, uint8_t **out, size_t *outlen)
{
	FILE *f = fopen(path, "rb");
	int64_t n;
	uint8_t *buf;

	if (!f) return -1;
	if (FSEEK_END(f) != 0) { fclose(f); return -1; }
	n = (int64_t)FTELL64(f);
	if (n < 0) { fclose(f); return -1; }
	if (FSEEK64(f, 0) != 0) { fclose(f); return -1; }
	buf = (uint8_t *)malloc((size_t)n ? (size_t)n : 1);
	if (!buf) { fclose(f); return -1; }
	if ((size_t)n && fread(buf, 1, (size_t)n, f) != (size_t)n) {
		free(buf); fclose(f); return -1;
	}
	fclose(f);
	*out = buf;
	*outlen = (size_t)n;
	return 0;
}

/* ------------------------------------------------------------------ */
/* packaging                                                           */
/* ------------------------------------------------------------------ */

int main(int argc, char **argv)
{
	const char *dir = NULL, *outpath = NULL;
	uint32_t sector_shift = 5;
	uint32_t ss;
	PackEntry *ents = NULL;
	size_t n = 0, cap = 0;
	FILE *out = NULL;
	char *listfile = NULL;
	size_t lf_len = 0;
	int64_t lf_idx = -1;
	char pathbuf[8192];
	uint64_t archive_size;
	uint64_t het_pos, bet_pos, md5_pos, bitmap_pos;
	uint8_t *het_table = NULL, *bet_table = NULL;
	size_t het_len = 0, bet_len = 0;
	uint32_t n_pieces;
	uint64_t md5_size;
	clock_t t0;

	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) {
			printf("Usage: %s [options] <dir> <out.ifs>\n"
			       "  -s, --sector-shift N  sector size = 512 << N (default 5)\n"
			       "  -h, --help            this help\n", argv[0]);
			return 0;
		} else if (!strcmp(argv[i], "-s") || !strcmp(argv[i], "--sector-shift")) {
			if (++i < argc) sector_shift = (uint32_t)strtoul(argv[i], NULL, 0);
		} else if (!dir) {
			dir = argv[i];
		} else if (!outpath) {
			outpath = argv[i];
		} else {
			fprintf(stderr, "unexpected argument: %s\n", argv[i]);
			return 1;
		}
	}
	if (!dir || !outpath) {
		fprintf(stderr, "Usage: %s [options] <dir> <out.ifs>\n", argv[0]);
		return 1;
	}
	ss = 512u << sector_shift;
	if (ss != 16384) {
		fprintf(stderr, "warning: non-standard sector size %u (the game expects 16384)\n", ss);
	}

	BuildIFSEncryptionTable();
	t0 = clock();

	/* manifest first (preserves order, flags and Extra) */
	if (load_manifest(dir, &ents, &n, &cap) != 0)
		printf("manifest: none, using the directory tree\n");
	else
		printf("manifest: %zu entries\n", n);

	/* pick up files added to the tree since unpacking */
	{
		PackEntry *sorted = NULL;
		if (n) {
			sorted = (PackEntry *)malloc(n * sizeof(PackEntry));
			if (sorted) {
				memcpy(sorted, ents, n * sizeof(PackEntry));
				qsort(sorted, n, sizeof(PackEntry), cmp_name);
			}
		}
		if (walk_tree(dir, "", &ents, &n, &cap, sorted, sorted ? n : 0) != 0)
			fprintf(stderr, "warning: cannot walk %s\n", dir);
		free(sorted);
	}

	if (n == 0) {
		fprintf(stderr, "no files found in %s\n", dir);
		return 1;
	}

	/* locate the listfile entry */
	for (size_t i = 0; i < n; i++) {
		if (!strcmp(ents[i].name, "(listfile)")) {
			lf_idx = (int64_t)i;
			ents[i].is_dir = 0;
			ents[i].flags = MPQ_FILE_EXISTS | MPQ_FILE_COMPRESS;
			break;
		}
	}

	/* generate the (listfile) content from the actual entry list */
	{
		size_t need = 32;
		for (size_t i = 0; i < n; i++)
			if (strcmp(ents[i].name, "(listfile)") != 0)
				need += strlen(ents[i].name) + 2;
		listfile = (char *)malloc(need);
		if (!listfile) { fprintf(stderr, "oom\n"); return 1; }
		lf_len = 0;
		for (size_t i = 0; i < n; i++) {
			size_t l;
			if (!strcmp(ents[i].name, "(listfile)")) continue;
			l = strlen(ents[i].name);
			memcpy(listfile + lf_len, ents[i].name, l);
			lf_len += l;
			listfile[lf_len++] = '\r';
			listfile[lf_len++] = '\n';
		}
	}
	/* add the listfile entry if the tree did not have one */
	if (lf_idx < 0) {
		if (add_entry(&ents, &n, &cap, "(listfile)", MPQ_FILE_EXISTS | MPQ_FILE_COMPRESS, 0, 0) != 0)
			return 1;
		lf_idx = (int64_t)(n - 1);
	}

	out = fopen(outpath, "w+b");
	if (!out) { perror(outpath); return 1; }
	{
		uint8_t zero[172] = {0};
		if (write_all(out, zero, sizeof(zero)) != 0) { perror("write"); return 1; }
	}

	/* ---- file data ---- */
	for (size_t i = 0; i < n; i++) {
		PackEntry *e = &ents[i];
		uint8_t *data = NULL;
		size_t size = 0;
		int own = 0;

		if (e->is_dir) {
			e->pos = e->size = e->csize = 0;
			e->flags = MPQ_FILE_EXISTS | MPQ_FILE_DELETE;
			continue;
		}

		if ((int64_t)i == lf_idx) {
			data = (uint8_t *)listfile;
			size = lf_len;
		} else {
			snprintf(pathbuf, sizeof(pathbuf), "%s/%s", dir, e->name);
			if (read_file(pathbuf, &data, &size) != 0) {
				fprintf(stderr, "missing file: %s\n", e->name);
				return 1;
			}
			own = 1;
		}

		if (size >= (1u << 26)) {
			fprintf(stderr, "file too large for the 26-bit size field: %s (%zu)\n", e->name, size);
			return 1;
		}
		if (size == 0) {
			e->pos = e->csize = e->size = 0;
			e->flags = MPQ_FILE_EXISTS | MPQ_FILE_COMPRESS;
			if (own) free(data);
			continue;
		}
		if ((uint64_t)FTELL64(out) > 0xFFFFFFFFull) {
			fprintf(stderr, "archive exceeds 4 GiB (32-bit file offsets)\n");
			return 1;
		}
		if (write_sectors(out, data, size, ss, &e->pos, &e->csize) != 0) {
			fprintf(stderr, "write failed: %s\n", e->name);
			return 1;
		}
		e->size = (uint32_t)size;
		e->flags = MPQ_FILE_EXISTS | MPQ_FILE_COMPRESS;
		if (own) free(data);
		if ((i % 4000) == 0)
			printf("  file %zu/%zu  %.1fs\n", i, n, (double)(clock() - t0) / CLOCKS_PER_SEC);
	}

	/* ---- BET ---- */
	{
		uint32_t count = (uint32_t)n;
		uint64_t earr_size = ((uint64_t)308 * count + 7) / 8;
		uint64_t harr_size = ((uint64_t)56 * count + 7) / 8;
		uint8_t *earr = (uint8_t *)calloc((size_t)earr_size, 1);
		uint8_t *harr = (uint8_t *)calloc((size_t)harr_size, 1);
		IFSBetTable b;
		uint8_t *body;

		if (!earr || !harr) { fprintf(stderr, "oom\n"); return 1; }
		for (uint32_t i = 0; i < count; i++) {
			uint64_t base = (uint64_t)i * 308;
			WriteBits(earr, base + 0, 32, ents[i].pos);
			WriteBits(earr, base + 32, 26, ents[i].size);
			WriteBits(earr, base + 58, 26, ents[i].csize);
			WriteBits(earr, base + 84, 32, ents[i].flags);
			WriteBits(earr, base + 244, 64, ents[i].extra);
			WriteBits(harr, (uint64_t)i * 56, 56, NameHash(ents[i].name) & 0x00FFFFFFFFFFFFFFull);
		}

		memset(&b, 0, sizeof(b));
		b.TableSize = (uint32_t)(sizeof(IFSBetTable) + earr_size + harr_size);
		b.EntryCount = count;
		b.TableEntrySize = 308;
		b.BitIndexFilePos = 0;
		b.BitIndexFileSize = 32;
		b.BitIndexCmpSize = 58;
		b.BitIndexFlagPos = 84;
		b.BitIndexHashPos = 116;
		b.UnknownRepeatPos = 116;
		b.BitCountFilePos = 32;
		b.BitCountFileSize = 26;
		b.BitCountCmpSize = 26;
		b.BitCountFlagSize = 32;
		b.BitCountHashSize = 128;
		b.UnknownZero = 0;
		b.HashSizeTotal = 56;
		b.HashSizeExtra = 0;
		b.HashSize = 56;
		b.HashArraySize = (uint32_t)harr_size;
		b.ExtraBitIndex = 244;
		b.ExtraBitCount = 64;

		body = (uint8_t *)malloc((size_t)sizeof(b) + (size_t)earr_size + (size_t)harr_size);
		if (!body) { fprintf(stderr, "oom\n"); return 1; }
		memcpy(body, &b, sizeof(b));
		memcpy(body + sizeof(b), earr, (size_t)earr_size);
		memcpy(body + sizeof(b) + earr_size, harr, (size_t)harr_size);
		EncryptIFSBlock((uint32_t *)body, (uint32_t)((sizeof(b) + earr_size + harr_size) / 4), BET_KEY);

		bet_len = sizeof(IFSSubHeader) + sizeof(b) + (size_t)earr_size + (size_t)harr_size;
		bet_table = (uint8_t *)malloc(bet_len);
		if (!bet_table) { fprintf(stderr, "oom\n"); return 1; }
		{
			IFSSubHeader sh;
			sh.Magic = BET_MAGIC;
			sh.Version = 1;
			sh.DataSize = (uint32_t)(sizeof(b) + earr_size + harr_size);
			memcpy(bet_table, &sh, sizeof(sh));
			memcpy(bet_table + sizeof(sh), body, sh.DataSize);
		}
		free(body);
		free(earr);
		free(harr);
	}

	/* ---- HET ---- */
	{
		uint32_t count = (uint32_t)n;
		uint32_t slots = (uint32_t)((uint64_t)count * 4 / 3);
		uint32_t width = bits_for(count);
		uint64_t idx_size = ((uint64_t)slots * width + 7) / 8;
		uint8_t *pres = (uint8_t *)calloc(slots, 1);
		uint8_t *idx = (uint8_t *)calloc((size_t)idx_size, 1);
		IFSHetTable h;
		uint8_t *body;
		size_t body_len = sizeof(h) + slots + (size_t)idx_size;

		if (!pres || !idx) { fprintf(stderr, "oom\n"); return 1; }
		if (slots < count) slots = count;

		for (uint32_t i = 0; i < count; i++) {
			uint64_t hash = NameHash(ents[i].name);
			uint32_t top = (uint32_t)(hash >> 56);
			uint32_t slot = (uint32_t)(hash % slots);

			while (pres[slot]) slot = (slot + 1) % slots;
			pres[slot] = (uint8_t)top;
			WriteBits(idx, (uint64_t)slot * width, width, i);
		}

		memset(&h, 0, sizeof(h));
		h.TableSize = (uint32_t)body_len;
		h.EntryCount = count;
		h.HashTableSize = slots;
		h.HashEntrySize = 64;
		h.IndexSizeTotal = width;
		h.IndexSizeExtra = 0;
		h.IndexSize = width;
		h.BlockTableSize = (uint32_t)idx_size;

		body = (uint8_t *)malloc(body_len);
		if (!body) { fprintf(stderr, "oom\n"); return 1; }
		memcpy(body, &h, sizeof(h));
		memcpy(body + sizeof(h), pres, slots);
		memcpy(body + sizeof(h) + slots, idx, (size_t)idx_size);
		EncryptIFSBlock((uint32_t *)body, (uint32_t)(body_len / 4), HET_KEY);

		het_len = sizeof(IFSSubHeader) + body_len;
		het_table = (uint8_t *)malloc(het_len);
		if (!het_table) { fprintf(stderr, "oom\n"); return 1; }
		{
			IFSSubHeader sh;
			sh.Magic = HET_MAGIC;
			sh.Version = 1;
			sh.DataSize = (uint32_t)body_len;
			memcpy(het_table, &sh, sizeof(sh));
			memcpy(het_table + sizeof(sh), body, body_len);
		}
		free(body);
		free(pres);
		free(idx);
	}

	het_pos = (uint64_t)FTELL64(out);
	if (write_all(out, het_table, het_len) != 0) { perror("write het"); return 1; }
	bet_pos = het_pos + het_len;
	if (write_all(out, bet_table, bet_len) != 0) { perror("write bet"); return 1; }

	{
		uint64_t after = bet_pos + bet_len;
		uint32_t pad = (uint32_t)((16384 - (after % 16384)) % 16384);
		if (pad) {
			uint8_t zeros[16384] = {0};
			if (write_all(out, zeros, pad) != 0) { perror("write pad"); return 1; }
		}
		archive_size = after + pad;
	}

	n_pieces = (uint32_t)(archive_size / 16384);
	md5_size = (uint64_t)n_pieces * 16 + 16;
	md5_pos = archive_size;
	bitmap_pos = md5_pos + md5_size;

	/* ---- header ---- */
	{
		uint8_t hdr[172];
		uint8_t hbet[16], hhet[16], hself[16];
		MD5_CTX md5;
		IFSHeader h;

		memset(hdr, 0, sizeof(hdr));
		memset(&h, 0, sizeof(h));
		h.Magic = NIFS_MAGIC;
		h.HeaderSize = 172;
		h.Version = 0;
		h.SectorSize = (uint16_t)sector_shift;
		h.ArchiveSize = archive_size;
		h.BetTablePos = bet_pos;
		h.HetTablePos = het_pos;
		h.MD5TablePos = md5_pos;
		h.BitmapPos = bitmap_pos;
		h.HetTableSize = het_len;
		h.BetTableSize = bet_len;
		h.MD5TableSize = md5_size;
		h.BitmapSize = n_pieces;
		h.MD5PieceSize = 16384;
		h.RawChunkSize = 16384;
		memcpy(hdr, &h, sizeof(h));

		md5_init(&md5); md5_update(&md5, bet_table, bet_len); md5_final(&md5, hbet);
		md5_init(&md5); md5_update(&md5, het_table, het_len); md5_final(&md5, hhet);
		memcpy(hdr + 124, hbet, 16);
		memcpy(hdr + 140, hhet, 16);
		md5_init(&md5); md5_update(&md5, hdr, 156); md5_final(&md5, hself);
		memcpy(hdr + 156, hself, 16);

		if (FSEEK64(out, 0) != 0) { perror("seek"); return 1; }
		if (write_all(out, hdr, sizeof(hdr)) != 0) { perror("write hdr"); return 1; }
	}

	/* ---- piece MD5 table + bitmap ---- */
	{
		uint8_t *md5s = (uint8_t *)malloc((size_t)md5_size);
		uint8_t *piece = (uint8_t *)malloc(16384);
		uint8_t self[16];
		MD5_CTX md5;

		if (!md5s || !piece) { fprintf(stderr, "oom\n"); return 1; }
		if (FSEEK64(out, 0) != 0) { perror("seek"); return 1; }
		for (uint32_t k = 0; k < n_pieces; k++) {
			size_t want = 16384;
			if ((uint64_t)(k + 1) * 16384 > archive_size)
				want = (size_t)(archive_size - (uint64_t)k * 16384);
			if (fread(piece, 1, want, out) != want) {
				fprintf(stderr, "read back failed at piece %u\n", k);
				return 1;
			}
			md5_init(&md5); md5_update(&md5, piece, want); md5_final(&md5, md5s + (size_t)k * 16);
		}
		md5_init(&md5); md5_update(&md5, md5s, (size_t)n_pieces * 16); md5_final(&md5, self);
		memcpy(md5s + (size_t)n_pieces * 16, self, 16);

		if (FSEEK64(out, md5_pos) != 0) { perror("seek"); return 1; }
		if (write_all(out, md5s, (size_t)md5_size) != 0) { perror("write md5"); return 1; }
		{
			uint8_t one = 1;
			for (uint32_t k = 0; k < n_pieces; k++)
				if (write_all(out, &one, 1) != 0) { perror("write bitmap"); return 1; }
		}
		free(md5s);
		free(piece);
	}

	fclose(out);

	printf("done: %zu entries, %llu bytes, %u pieces, %.1fs\n",
	       n, (unsigned long long)bitmap_pos + n_pieces,
	       n_pieces, (double)(clock() - t0) / CLOCKS_PER_SEC);

	for (size_t i = 0; i < n; i++) free(ents[i].name);
	free(ents);
	free(listfile);
	free(het_table);
	free(bet_table);
	return 0;
}
