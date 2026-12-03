/*
 * nifs_common.c -- shared primitives for the NIFS tools
 *
 * See docs/NIFS.md for the format notes and the reverse-engineering evidence.
 */

#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

#include "nifs_common.h"

uint32_t IFSEncryptionTable[0x500];

static uint32_t rol32(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }

/* ------------------------------------------------------------------ */
/* crypto                                                              */
/* ------------------------------------------------------------------ */

void BuildIFSEncryptionTable(void)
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

uint32_t HashString(const char *Value, uint32_t HashOffset)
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
 */
void DecryptIFSBlock(uint32_t *Data, uint32_t Dwords, uint32_t Hash)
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

/* Mirror of DecryptIFSBlock: the feedback uses the plaintext. */
void EncryptIFSBlock(uint32_t *Data, uint32_t Dwords, uint32_t Hash)
{
	uint32_t Temp = 0xEEEEEEEE;

	for (uint32_t i = 0; i < Dwords; i++) {
		uint32_t Plain;
		Temp += IFSEncryptionTable[0x400 + (Hash & 0xFF)];
		Plain = Data[i];
		Data[i] = Plain ^ (Temp + Hash);
		Temp += Plain + (Temp << 5) + 3;
		Hash = (Hash >> 11) | (0x11111111 + ((Hash ^ 0x7FF) << 21));
	}
}

/* ------------------------------------------------------------------ */
/* MD5 (only used for the optional archive password)                   */
/* ------------------------------------------------------------------ */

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

void md5_init(MD5_CTX *c)
{
	c->h[0] = 0x67452301; c->h[1] = 0xEFCDAB89;
	c->h[2] = 0x98BADCFE; c->h[3] = 0x10325476;
	c->len = 0; c->fill = 0;
}

void md5_update(MD5_CTX *c, const void *data, size_t n)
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

void md5_final(MD5_CTX *c, uint8_t out[16])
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

uint32_t PasswordKey(const char *pw)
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
uint64_t ReadBits(const uint8_t *buf, uint64_t bitoff, uint32_t n)
{
	uint64_t v = 0;
	for (uint32_t i = 0; i < n; i++)
		v |= (uint64_t)((buf[(bitoff + i) >> 3] >> ((bitoff + i) & 7)) & 1) << i;
	return v;
}

void WriteBits(uint8_t *buf, uint64_t bitoff, uint32_t n, uint64_t v)
{
	for (uint32_t i = 0; i < n; i++)
		if ((v >> i) & 1)
			buf[(bitoff + i) >> 3] |= (uint8_t)(1 << ((bitoff + i) & 7));
}

uint32_t le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

uint32_t rd32(const uint8_t *p, size_t avail)
{
	uint32_t v = 0;
	for (size_t i = 0; i < 4 && i < avail; i++)
		v |= (uint32_t)p[i] << (8 * i);
	return v;
}

uint32_t rd16(const uint8_t *p, size_t avail)
{
	uint32_t v = 0;
	for (size_t i = 0; i < 2 && i < avail; i++)
		v |= (uint32_t)p[i] << (8 * i);
	return v;
}

/* 64-bit name hash, libgcloud.so sub_2E5B90 + sub_2EF5F8. */
uint64_t NameHash(const char *name)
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
