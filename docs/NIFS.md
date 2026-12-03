# NIFS 格式笔记（本工具支持的变体）

> 测试对象：`data_1.0.83.0_r677839.ifs`（2,280,165,442 字节，Unity 2017.4.28f1 打包）。
> 结论来自客户端 `libgcloud.so` 反编译（NIFS 源码路径
> `.../IIPS/Source/src/NIFS/lib_src/src/`）以及真实文件实测。

## 1. 文件头

92 字节 packed，与 halloweeks/ifs-unpacker 的结构一致：

```c
uint32_t Magic;          // 'nifs' = 0x7366696E
uint32_t HeaderSize;     // 172
uint16_t Version;        // 0
uint16_t SectorSize;     // 扇区位移，5 -> 16384 字节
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
```

`SFileOpenArchive` 按 512 字节步长扫描 `'nifs'` 魔数，然后校验
`HeaderSize == 0xAC`。

## 2. HET / BET 表

两张表都有 12 字节外层头：

```c
uint32_t Magic;    // HET = 0x1A544548 ('HET\x1a')
                   // BET = 0x1A544542 ('BET\x1a')
uint32_t Version;  // 1
uint32_t DataSize; // 表体长度（不含这 12 字节）
```

表体是 StormLib `DecryptMpqBlock` 风格的分组解密，但**密钥滚动公式不同**：

```c
key = (((~key) << 21) + 0x11111111) | (key >> 11);
```

（标准 StormLib 是 `ROL(key, 21) + 0x11111111`，直接套用会得到乱数。）

密钥：

| 表 | 无密码 | 有密码 |
|---|---|---|
| HET | `HashString("(hash table)", 0x300)` = `0xC3AF3770` | `sum(md5_hex(pw))` |
| BET | `HashString("(block table)", 0x300)` = `0xEC83B3A3` | `sum(md5_hex(pw))` |

密码来自文件名参数 `path?password=...`，客户端会先做
`hex(md5(value))`，再把 32 个 ASCII 字符求和作为 key（很弱）。

### HET

解密后 32 字节头（8 个 dword）：

```text
[0] TableSize       表体总长（校验用）
[1] EntryCount
[2] HashTableSize   槽数（= EntryCount*4/3）
[3] HashEntrySize   哈希位宽（64）
[4] IndexSizeTotal  每槽索引位宽
[5] IndexSizeExtra
[6] IndexSize       每槽索引位宽
[7] BlockTableSize  索引表字节数
```

布局：`32 + HashTableSize(每槽 1 字节指纹) + BlockTableSize(每槽 IndexSizeTotal 位)`。

查找是开放寻址 + 线性探测：

```c
slot = hash % HashTableSize;
top  = (uint8_t)(hash >> 56);
while (present[slot]) {
    if (present[slot] == top) {
        idx = read_bits(index, slot * IndexSizeTotal, ceil(log2(EntryCount)));
        if (entry[idx].hash64 == hash) return idx;
    }
    slot = (slot + 1) % HashTableSize;
}
```

### BET

解密后 84 字节头（21 个 dword）：

```text
[0] TableSize         [1] EntryCount        [2] TableEntrySize（每条位数）
[3] BitIndexFilePos   [4] BitIndexFileSize  [5] BitIndexCmpSize
[6] BitIndexFlagPos   [7] BitIndexHashPos   [8] UnknownRepeatPos
[9] BitCountFilePos   [10] BitCountFileSize [11] BitCountCmpSize
[12] BitCountFlagSize [13] BitCountHashSize [14] UnknownZero
[15] HashSizeTotal    [16] HashSizeExtra    [17] HashSize
[18] HashArraySize（字节） [19] ExtraBitIndex [20] ExtraBitCount
```

布局：`84 + EntryCount*TableEntrySize/8（条目位图）+ HashArraySize（名字哈希位图）`。

条目字段（位偏移/宽度都来自表头）：

| 字段 | 位索引 | 位宽 |
|---|---|---|
| 文件偏移 | `[3]` | `[9]` |
| 原始大小 | `[4]` | `[10]` |
| 压缩大小 | `[5]` | `[11]` |
| flags | `[6]` | `[12]` |
| 附加 64 位字段 | `[19]` | `[20]` |

名字哈希位图：每个条目 `HashSize`（56）位。

## 3. 名字哈希

`libgcloud.so sub_2E5B90` + `sub_2EF5F8`，不是 MPQ 的 NAME_A/NAME_B：

1. 逐字节替换：`A-Z -> a-z`，`/ -> \`；
2. 3 个累加器（初值 `r4=r5=2+len+0xDEADBEEF`，`r6=1+r5`），每 12 字节一轮，
   旋转常量 `28, 26, 24, 16, 13, 28`；
3. 结果 `(r4 << 32) + r6`，并强制置 bit63。

名字形如 `data/assetbundle/xxx.u`（大小写不敏感，`/` 与 `\` 等价）。

## 4. 分块与压缩

当 `flags & 0xFF00` 非零时，文件数据是一张分块偏移表：

```c
nsect = ceil(size / (512 << sector_shift));
offs  = 读 nsect+1 个 u32;   // 相对数据区起点
for (k = 0; k < nsect; k++) {
    if (offs[k+1] - offs[k] >= want) 原样拷贝;   // 没有掩码字节
    else                             解压;       // 首字节才是掩码
}
```

压缩掩码：

| mask | 算法 |
|---|---|
| `0x02` | zlib |
| `0x10` | bzip2（可选，`-DHAVE_BZIP2`） |
| `0x20` | LZMA：`[00][5 props][8 size][data]`（可选，`-DHAVE_LZMA`） |
| `0x12` | bzip2 后再 zlib |
| `0x00` | 原样 |

## 5. 文件加密

`flags & 0x10000`：

- 数据 key = `HashString(纯文件名, 0x300)`（最后一个 `/` 或 `\` 之后）；
- `flags & 0x20000` 时 `key = (key + filePos) ^ fileSize`；
- 每个分块再叠加扇区号：`key + sector_index`。

分块偏移表本身也可能被加密，key 为数据 key - 1，或利用
「明文第一个 dword == 表长度」从密文反推。

## 6. flags

| 值 | 含义 |
|---|---|
| `0x80000000` | 条目存在 |
| `0x08000000` | 目录/删除标记（size 为 0） |
| `0x00000200` | 压缩 |
| `0x00010000` | 加密 |
| `0x00020000` | FIX_KEY |
| `0x04000000` | 分块 CRC（偏移表多 4 字节） |

## 7. 实测

- 全量 34,501 条非空条目解压成功，合计 2,497,143,604 字节；
- `data/assetbundle/animation_action_dance_f_back_pifeng_b.u` 与 APK 原件
  MD5 一致（`4cfbe7dc5d2be6c377942e5731ea5654`）；
- 内嵌 `(listfile)` 解出 1,927,428 字节 / 34,514 行，全部能反查到条目。

## 8. 与 PUBG 变体的差异

| 项 | PUBG `nifs` | 本变体 |
|---|---|---|
| 92 字节头 | 一致 | 一致 |
| HET/BET 外层头 | 无 | `'HET\x1a'`/`'BET\x1a'` + 长度 |
| 表 key 滚动 | `ROL(key,21)+0x11111111` | `(((~key)<<21)+0x11111111)\|(key>>11)` |
| 密码 | 无 | `?password=` -> MD5 hex -> 字节和 |
| 名字哈希 | NAME_A/NAME_B | 自定义 3 累加器哈希 |
| 分块掩码 | 每块都有 | 仅压缩块有 |
| 加密分块表 | 无 | 表本身加密 |

## 9. 重打包

从解包目录重建时，必须重算整条完整性链（任一处不对，客户端打开就会失败）：

1. 每个 16 KiB 分片的 MD5（覆盖 `[0, archive_size)`，最后一片可不足 16 KiB）
2. MD5 表末尾 16 字节 = `MD5(表体)`
3. `header[124:140]` = `MD5(BET 整表)`（含 12 字节外层头）
4. `header[140:156]` = `MD5(HET 整表)`
5. `header[156:172]` = `MD5(header[0:156])`
6. 位图 = 全 1（每个分片 1 字节）

`nifs_unpack` 会在输出目录写 `.nifs-manifest.tsv`：

```text
NIFS1\t<sector_shift>
<index>\t<flags>\t<extra>\t<name>
```

`nifs_pack` 用它保留条目顺序、flags 和 64 位附加字段；manifest 不存在时
按目录树重建（附加字段置 0）。两种方式都会重新生成 `(listfile)`、HET/BET、
分片 MD5、位图和头部 MD5，不依赖原包。
