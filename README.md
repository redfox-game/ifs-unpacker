# ifs-unpacker

Tencent NIFS (`.ifs`) archive tools: **unpack** and **repack**.

Originally by [halloweeks](https://github.com/halloweeks/ifs-unpacker) for the
PUBG Mobile variant. This fork adds support for the NIFS variant used by newer
Unity titles:

- 12-byte `HET\x1a` / `BET\x1a` table wrappers and the modified key schedule
- custom 64-bit name hash (lowercase, `/` -> `\`) instead of MPQ NAME_A/NAME_B
- per-sector compression byte only on compressed sectors
- optional archive password and encrypted `(listfile)`
- names are resolved through the embedded `(listfile)` or an external one
- repacking from the unpacked tree, including the full MD5 chain

See [docs/NIFS.md](docs/NIFS.md) for the format notes.

## Build

```bash
make            # builds nifs_unpack and nifs_pack
# or
cc -O2 -o nifs_unpack nifs_unpack.c nifs_common.c -lz
cc -O2 -o nifs_pack   nifs_pack.c   nifs_common.c -lz
```

Optional decompressors (not needed for every archive):

```bash
cc -O2 -DHAVE_BZIP2 -o nifs_unpack nifs_unpack.c nifs_common.c -lz -lbz2
cc -O2 -DHAVE_LZMA  -o nifs_unpack nifs_unpack.c nifs_common.c -lz -llzma
```

## Unpack

```text
Usage: nifs_unpack [options] <archive.ifs> [output_dir]

  -p, --password <str>   archive password (rarely used)
  -l, --listfile <file>  external name list (one path per line)
  -n, --no-listfile      ignore the embedded (listfile)
  -t, --test             verify extraction, do not write files
  -L, --list             list entries
  -e, --extract <path>   extract one entry to stdout
  -v, --verbose          print every file
  -h, --help             this help
```

```bash
# extract everything to ./nifs (names from the embedded listfile)
./nifs_unpack data.ifs

# extract only the names listed in a file
./nifs_unpack -l names.txt data.ifs out/

# verify every entry without writing
./nifs_unpack -t data.ifs

# dump one file (e.g. the name list)
./nifs_unpack -e "(listfile)" data.ifs > listfile.txt
```

Output paths keep the archive's directory layout; `\` and `/` are both treated
as separators. Directory records (size 0) are created as directories.

The extractor also writes `.nifs-manifest.tsv` into the output directory. It
records the entry order, flags and the extra 64-bit field so `nifs_pack` can
rebuild a byte-compatible archive. It is not needed to read the files.

## Repack

```text
Usage: nifs_pack [options] <dir> <out.ifs>

  -s, --sector-shift N  sector size = 512 << N (default 5 == 16384)
  -h, --help            this help
```

The original archive is **not** required:

```bash
./nifs_unpack data.ifs work/          # 1. unpack (writes the manifest too)
$EDITOR work/data/...                 # 2. change whatever you need
./nifs_pack work/ new.ifs             # 3. rebuild the archive
```

`nifs_pack` walks the directory, recompresses every file (zlib, 16 KiB
sectors), rebuilds the HET/BET tables and the name hashes, regenerates
`(listfile)` from the actual file set, and recomputes the whole integrity
chain:

- per-piece MD5 table (16 KiB pieces) and its trailing self-MD5
- the bitmap
- the BET and HET MD5s in the header
- the header self-MD5

Files added to the tree are picked up automatically; files listed in the
manifest but missing on disk abort the pack with an error. If the manifest is
deleted the packer still works from the directory alone (the extra 64-bit
field is then zeroed).

## Format summary

```text
[92B header 'nifs']
[file data ...]
[HET table: 12B wrapper + encrypted body]
[BET table: 12B wrapper + encrypted body]
[padding to 16 KiB]
[MD5 piece table + self-MD5][bitmap]
```

The HET table is an open-addressed hash table (1-byte fingerprint + 16-bit
index per slot) and the BET table is a bit-packed entry array plus 56-bit name
hashes. Details, constants and the reverse-engineering evidence are in
[docs/NIFS.md](docs/NIFS.md).

## License

MIT, see [LICENSE](LICENSE). Original code copyright halloweeks.
