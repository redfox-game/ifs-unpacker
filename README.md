# ifs-unpacker

Tencent NIFS (`.ifs`) archive extractor.

Originally by [halloweeks](https://github.com/halloweeks/ifs-unpacker) for the
PUBG Mobile variant. This fork adds support for the NIFS variant used by newer
Unity titles:

- 12-byte `HET\x1a` / `BET\x1a` table wrappers and the modified key schedule
- custom 64-bit name hash (lowercase, `/` -> `\`) instead of MPQ NAME_A/NAME_B
- per-sector compression byte only on compressed sectors
- optional archive password and encrypted `(listfile)`
- names are resolved through the embedded `(listfile)` (or an external one)

See [docs/NIFS.md](docs/NIFS.md) for the format notes.

## Build

```bash
cc -O2 -o ifs_unpack nifs_unpack.c -lz
```

Optional decompressors (not needed for every archive):

```bash
cc -O2 -DHAVE_BZIP2 -o ifs_unpack nifs_unpack.c -lz -lbz2
cc -O2 -DHAVE_LZMA  -o ifs_unpack nifs_unpack.c -lz -llzma
```

## Usage

```text
Usage: ifs_unpack [options] <archive.ifs> [output_dir]

  -p, --password <str>   archive password (rarely used)
  -l, --listfile <file>  external name list (one path per line)
  -n, --no-listfile      ignore the embedded (listfile)
  -t, --test             verify extraction, do not write files
  -L, --list             list entries
  -e, --extract <path>   extract one entry to stdout
  -v, --verbose          print every file
  -h, --help             this help
```

Examples:

```bash
# extract everything to ./nifs (names from the embedded listfile)
./ifs_unpack data.ifs

# extract only the names listed in a file (one path per line)
./ifs_unpack -l names.txt data.ifs out/

# verify every entry without writing (prints ok/failed counters)
./ifs_unpack -t data.ifs

# list entries: index, flags, sizes, extra field
./ifs_unpack -L data.ifs

# dump one file (e.g. the name list)
./ifs_unpack -e "(listfile)" data.ifs > listfile.txt

# no listfile -> files are written as 000000.bin, 000001.bin, ...
./ifs_unpack -n data.ifs out/
```

Output paths keep the archive's directory layout; `\` and `/` are both treated
as separators. Directory records (size 0) are created as directories. With
`-l`, only the listed entries are extracted; without it the embedded
`(listfile)` names everything, and unnamed entries fall back to
`000000.bin` style names.

## Format summary

```text
[92B header 'nifs']
[file data ...]
[HET table: 12B wrapper + encrypted body]
[BET table: 12B wrapper + encrypted body]
[MD5 table][bitmap]
```

The HET table is an open-addressed hash table (1-byte fingerprint + 16-bit
index per slot) and the BET table is a bit-packed entry array plus 56-bit name
hashes. Details, constants and the reverse-engineering evidence are in
[docs/NIFS.md](docs/NIFS.md).

## License

MIT, see [LICENSE](LICENSE). Original code copyright halloweeks.
