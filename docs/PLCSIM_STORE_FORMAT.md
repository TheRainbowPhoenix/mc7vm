# PLCSIM persisted store (TestDebug\AdditionalFiles\SIM\fatInt) - what is decoded

Source: `TestDebug.zip` (PLCSIM V15-era project, CPU "6ES7 211-1AE40-0XB0;V4.0" = S7-1200 1211C, one OB `Main`, no DB).
Tiers: **[P]** parsed from these files and verified (the parser consumes every byte), **[D]** matches names/classes in the vPLC DLL, **[I]** inferred, **[?]** not decoded.
Tools: `tools/omsstore.py` (dump), `tools/omsdec.py` (S7CommPlus value codec), `tools/inspect_loadable.py`.

## 1. Layout on disk [P]

```
fatInt/
  S7_JOB.S7S                  "PROGRAM\n\r"   job marker
  RData/retain.o              retentive-memory flash image (section 3)
  SIMATIC.S7S/OMSSTORE/
    VersionInfo               store version + "1;6ES7 211-1AE40-0XB0;V4.0"
    CONSISTENCY_2             timestamp (BCD 2026-09-24 21:36:42) + list of [class u32][state u8]; 'transaction/consistency' marker [I]
    <CLASS8>/                 one directory per *root class* of a persisted subtree (00000001 ASRoot, 2 HWConfiguration, 3 PLCProgram,
                              0C CommCont, 72 TextContainer, C9 OMS::Root, E2 PredefinedTypes, 219 types, A32 = OB class 0xA32)
      HIERARCHY_<n>           the tree skeleton of that subtree: nodes of [class u32][composition aid vlq][object file id], nested
                              (parsed enough to see ids; exact framing [?])
      0/<ID8>                 object file, "core" attributes (what the runtime needs)
      1/<ID8>                 companion file of object <ID>-1: "design-time" attributes (what upload/the editor needs)
```
`<ID8>` is a running object-file number (hex). Companion pairs seen: 0x14/0x15 CPU proxy, 0x18/0x19, 0x1a/0x1b, 0x2a/0x2b IArea, 0x2c/0x2d QArea,
0x2e/0x2f MArea, 0x30/0x31 OB Main, 0x36/0x37, 0x38/0x39, 0x3a/0x3b text libraries (the big ones: 111 kB and 48 kB).

## 2. Object file encoding = the S7CommPlus object/value encoding zOMSp already speaks [P]

```
a6 <u32 class RID> <u8 flags>        object header   (RID 0x8a32_0001 = class 0xA32 | 0x8000_0000 'instance', instance 1)
{ a3 <vlq attrId> <value> }*          attribute        value = <flags><type> payload  (types: 1/2/6 u8, 3/7 u16, 4/5 vlq, 8 s32, 0x14 blob, 0x15 string, 0x17 struct, 0x40 sparse array ...)
{ a4 <vlq attrId> <u32 target RID> }* reference
af <u8>                               end (omitted when another object follows in the same file)
a1 <vlq> <u32> <flags> ... a2         nested object (seen inside Rack_0; header layout inferred [I])
```
`flags 0x30/0x20/0x0`: 0x30 = tree-root object, 0x20 = normal persistent object, 0 = companion (`1/`) object [I].
46 files, 61 objects, 0 parse errors. Attribute ids resolve with the DLL attribute table (0xe9 Name, 0x995 LastModified, 0x996 LoadMemorySize, 0x993 WorkingMemorySize, 0xa14 Code ...).

### The OB `Main` as stored (A32/0/00000030, 1574 B, 31 attributes) [P][D]
Core file: Name, LastModified, **LoadMemorySize 3016**, **WorkingMemorySize 18**, IdentES, Title, SPL_IFRHash, BlockNumber 1, BlockLanguage 2, KnowhowProtected (struct), Binding (struct),
**OptimizeInfo**, TOblockSetNumber, AdditionalMAC, **Code (210 B)**, ParameterModified, intRefData, NetworkTitles, **CalleeList** (`00000000` = empty), **InterfaceSignature**, LocalErrorHandling,
**LongConstants** (12 B), RegisterPassing, StartInfoType, PIP 0xffff, ref 0x80a -> object 0x60 (ProgramCycle).
Companion `1/00000031` (1766 B): InterfaceDescription, CompilerSwiches, LineComments, XrefInfo, BodyDescription, DebugInfo - blobs `98 00 00 02` + zlib **with a preset dictionary** (FDICT set; dictionary not recovered [?]).
This is exactly the attribute -> compile-slot table of PLC_STORAGE_AND_DOWNLOAD.md section 3, now seen on real stored data: InterfaceSignature here is the 44-byte form `00 00 00 2c | hash8 | 0020 0001 ...`
(+12 = 32, +14 = 1) which is what the ARM header check requires; the AX-built pfb carries the 56-byte form (+12 = 40) which the x86 DLL also accepted.

### `Code` container [P]
`Code` and `OptimizeInfo` are not raw MC7+ bytes: they are a container of chunks separated by magic `ef be ad de` (0xDEADBEEF):
header chunk (len 0x7c, version 1, 2 sections; per section: length 0x32, type/flags 0x400 / 0x101, 8-byte id, plus a 60-byte opaque blob that looks like a wrapped key) then
section 0 (32 B in Code, 64 B in OptimizeInfo, high entropy), section 1 (18 B = WorkingMemorySize, high entropy), section 2 (empty). Payload is encrypted/obfuscated [I]; the key path is not decoded [?].
So a PLCSIM store holds **protected** code; PLCSIM decrypts before the vPLC compile (the DLL only ever sees plaintext, as in our bins).

### Other objects [P]
IArea/QArea/MArea (class 0x50/0x51/0x52, ids 0x2a/0x2c/0x2e): LoadMemorySize 81, ValueInitial = struct 1533 {1: u32 0x90010000 (area RID), 6: 0, 3/4/5: empty blobs}; TagsCount 0.
`EsInfo_FFFF`/`EsInfo_0001` (class 0x8a11....): `MainContainer` = plain zlib XML `<PlcContentInfo>` listing ControllerAreas (Rid 80/81/82) and constants - the ES-side inventory.
HW: station / rack / CPU objects (classes 0x20, 0x22, 0x30-0x35, 0x88e1....) with `Rucksack` = text of the HW config (`2;#144115188075855872="1"#...="S71200\DEVICE\MDD_S71200-Device_1.0 [14.0.0.0]"`), LADDR, DTI_*.

## 3. retain.o = retentive-memory flash image [P]
`u32 head (9163dc34)` then records `[u8 type][u8 version][u16 LE length][data][pad to 4 with 0xFF]`; 10 records end exactly at EOF (13536 B).
| type | len | meaning |
|---|---|---|
| 0x0a | 80 | opaque (hash/MAC-like) [?] |
| 0x04, 0x0d, 0x0b | 16 / 24 / 40 | zeroed status blocks [?] |
| 0x03 | 1 | flag |
| 0x05 | 264 | zeroed table, begins `87 63 02 00` [?] |
| 0x0c | 4 | counter |
| 0x01 | 8 | `01 00 00 00 03 00 00 00` |
| **0x02** | **10248** | **retentive area: 8-byte header (`b7 1d c1 04`, 0) + 10240 B = 10 KiB, all 0xFF = erased flash (no retain data was written)** |
| 0x00 | 2804 | diagnostic buffer: 64-bit timestamps + event records [I] |
Record 2 decoded from the DLL [D] (`RetentiveBlockList`, see docs/OMSP_COMPATIBILITY.md section 5): `u32 CRC | u32 LE total | retain
data of all retentive blocks concatenated`, CRC = MSB-first CRC-32 (poly 0x04C11DB7, init 0x04C11DB7, no final xor) over a 9-byte
field at +336 of each block's owner object; empty list -> `b7 1d c1 04` (the init value). Earlier reading "8-byte header + RID" was wrong.
10240 B is the retentive size of a 1211C. 0xFF = erased state ties in with the firmware's `NorErasePhyBlk` / `NorWrPhyPage` primitives: the store emulates NOR flash.

## 4. What this means for the vPLC store
* Persisted form = per-object attribute files in the S7CommPlus encoding, split core (`0/`) vs design-time (`1/`), grouped per root class with a HIERARCHY skeleton and a CONSISTENCY marker.
  zOMSp's `wire.zig` object/value reader already parses this encoding; a writer for `a6/a3/a4/af` and the value kinds above is all a vPLC store needs for round-trip.
* DB data is not in this project (no DB). A project with a DB (standard + optimized, retain and non-retain) is the missing piece to confirm `ValueActual`/`ValueInitial` and the classic/retain/volatile blob layout on disk.
* Retain is a separate flash-like file (`retain.o`) with 0xFF = erased semantics; a vPLC should keep retain blobs there, not in the DB shm.
* Open: dictionary for the `98 00 00 02` + zlib(FDICT) blobs; the DEADBEEF code container key; HIERARCHY framing; CONSISTENCY semantics; record types of retain.o other than 0x02.

## 5. Snapshot 3 (TestDebug_new_db): an optimized DB, fully decoded [P]

`tools/omsdbtype.py PATH/fatInt` prints every member of every DB with its storage place and value. For `DB_GLOBAL_Data_block_1` (DB3, 17 members) all values equal the TIA start values.

### 5.1 The DB object (`00000A0E/0/00000010`, class 0xA0E, RID 0x8a0e0003)
Attributes: Name, LoadMemorySize 3081, **WorkingMemorySize 652 (= 272 retain + 380 volatile)**, BlockNumber 3, BlockLanguage 5 (DB), ReadOnly, ClassicRetain 0, InitialChanged, **ValueInitial**, StructureModified,
IdentES/InterfaceDescription (compressed, dictionary unknown). No ValueActual attribute is stored: the persisted values are the initial values; actual retain values live in retain.o.

`ValueInitial` = struct 1533 = **OMS_TypeSafeBLOB** with exactly the DLL member ids [D]: 1 `description_rid` (0x92000003 = type description of DB3), 6 `typeinfo_mod_time`, 3 `classic_blob` (0 B: optimized DB), 4 `retain_blob` (272 B), 5 `volatile_blob` (380 B).

### 5.2 Blob layout (optimized access) [P]
```
retain_blob (272)                      volatile_blob (380)
0x000 Real entry_optim1  67.67         0x000 06 00 00 03  header [?] (TO DBs: description RID here)
0x004 Real entry_optim2  69.69         0x004 Real entry_db_1_real 42.42
0x008 Real entry_optim3  96.96         0x008 Real entry_db_2_real 42.69
0x00c String entry_str_optim (256 B)   0x00c Real entry_db_3_real 69.69
      fe 0c "Hello Retain" ...         0x010 String entry_str (256 B)  fe 0b "Hello World"
0x10c Byte: retain Bools packed        0x110 Byte: volatile Bools packed
      bit0 optim, 1 optim_1 ... 5 _5,        bit0 entry_db_0_bool, bit1 entry_bool_optim_6
      bit6 optim_7  -> 0x46                  -> 0x02
0x10d..0x10f pad                       0x111..0x17b zero (reserve, ~100 B: TIA 'memory reserve' [I])
```
Rules seen: members are split by Retain flag into two blobs; inside a blob 4-byte types first, then Strings, then all Bools packed 8 per byte at the end; big-endian values.
**String = [u8 max=254][u8 actual len][254 chars]** (256 bytes). The first character of `entry_str_optim` is retain_blob+0x0e ('H'); length byte at +0x0d.

### 5.3 Type description = the OffsetInfo table (`00000219/0/00000005`, object RID 0x92000003) [P][D]
Header attrs include a struct (aid 0x263) with **0x607 size_classic = 0, 0x608 size_retain = 272, 0x609 size_volatile = 380** (FunctionBlockPadding_s ids from the DLL), then a packed member table, one entry per member (LE):
```
u32 lid | u32 hash | u8 type (01 Bool, 08 Real, 13 String) | u8 ? (8a/9a) | u8 c0 | u8 X | u16 offset | u16 t_com_offset      16 B
String: ... | u8 X | u16 maxlen | u16 ? | u32 offset | u32 t_com_offset                                                  24 B
X bit7 = section (1 = retain, 0 = volatile), bits 4-6 = classic bit (t_com_bit_offset), bits 0-3 = bit in the optimized byte.
```
`t_com_offset` is the **standard (classic) address** the member would have: Bool 0.0, Reals 2/6/10/14/18/22, Strings 26 and 282, Bools 538.0-538.7. So the PLC keeps both layouts: the optimized blob layout the code uses and the classic offset for t_com (PUT/GET) style access.
The 4-byte hash is not CRC32/FNV/Adler of the name [?]; names are only in the compressed InterfaceDescription. A 2-byte filler (`00 40`, `00 60`) appears inside long tables [?].

### 5.4 retain.o record 0x02 now holds data
`[u32 80 04 23 bc][u32 LE 0x110 = 272][retain_blob of DB3, byte-identical to ValueInitial.retain_blob]`, then 0xFF (erased). The first u32 is not CRC32 of the blob [?] (per-DB id or checksum).
So: **retentive memory = concatenation of retain blobs**, one per DB with retain members, each `[u32 id/chk][u32 len][blob]`.

### 5.5 Code blocks
Main, FB_FBD_Block_1, FB_LAD_Block_1, FC_LAD_Block_1, FC_SCL_sub_Block_1: Code is always the same 4-chunk `ef be ad de` container (210-224 B, encrypted), InterfaceSignature 48 B `00 00 00 2c | 8-byte hash | 00 20 00 01 ...`. Still not decryptable here.

### 5.6 vPLC consequence (store design)
DB n in the vPLC = { type description (member table above), retain blob, volatile blob, classic blob }. Map:
* standard-access DB: classic blob == z7 `DB n` bytes (S7 absolute addresses work 1:1);
* optimized DB: retain + volatile blobs are separate buffers; z7/OMSp symbolic access goes through the member table; absolute PUT/GET uses `t_com_offset`;
* retain blobs are persisted in a retain.o-like file `[id][len][blob]...` with 0xFF erased tail; volatile blobs are re-initialized from ValueInitial on cold start.

## 5b. Snapshot 4 (TestDebug_new_udt): arrays, structs and a UDT in an optimized DB, fully decoded [P]
DB3 `DB_GLOBAL_Data_block_1` (type RID 0x92000003, retain 556 B, volatile 660 B) adds `entry_arr1` Array[0..3] of Int, `entry_arr2`
Array[0..9] of Bool, `entry_struct` (Real, Int, String, Byte, 8 Bool), `udt1` "User_data_type_1" (Bool, Bool, Int, Array[0..1] of Byte,
Real), each once non-retain and once retain. `tools/omsdbtype.py` decodes all 81 leaves; every value equals the TIA start values.

Member table (`ab 00 <u16> 00 00 80`, entries little-endian, optional 2-byte filler `00 xx` between entries):
```
entry := u32 lid | u32 name hash | u8 softdatatype | u8 flags | u8 b10 | u8 b11 | tail
flags : low nibble 0xa; high nibble = base + ext; base 8 in the DB's own table, 1 in a struct / UDT table
ext 0 (16 B) scalar  : u16 offset | u16 t_com          (struct / UDT table: u16 t_com | u16 offset - visible in the UDT)
ext 1 (24 B) String  : u16, u16 = maxlen and byte size (order differs between the two tables) | u32 offset | u32 t_com
ext 2 (32 B) Array   : u32 0 | u32 offset | u32 t_com | i32 lower bound | u32 count          element type = softdatatype
ext 4 (44 B) Struct  : u32 0 | u32 offset | u32 t_com | u32 type RID | u64 (struct: time stamp-like, UDT: 0) | u64 0
bit byte X           : b11 in a DB table (bit 7 = retain blob), b10 in a struct table (bit 7 set); bits 4-6 classic bit, 0-2 bit
```
* A Struct has its own anonymous type object (0x92010003 / 0x92030003, one per declaration); the UDT one shared type (0x91000001),
  all in the same `00000219` file. Struct members are relative to the struct's offset (in the struct's blob) and t_com.
* Optimized layout inside a struct / UDT: 4-byte members first, then 2-byte, then bytes, then the Bool byte (UDT: Real 0, Int 4,
  Byte[2] 6, Bools 8, size 12); classic layout = declaration order (Bools 0, Int 2, Byte[2] 4, Real 6, size 10).
* Bool arrays are bit-packed in both layouts (`9a 01` = F,T,F,T,T,F,F,T,T,F), from the entry's bit.
* PLCSIM's own tag reader agrees [D] (`Siemens.Simatic.PlcSim.BL.VariableService` `TagUpload/ArrayMixin.cs`, `TypeMember.cs`):
  scalar arrays step by the packed size in bits; arrays of String / Struct step by the type's padding (classic vs optimized "Nena"
  sizes; FB padding classic / volatile / retain); multi-dimensional arrays are linearised row-major; struct offsets carry Classic and
  Nena byte + bit.

## 5c. Snapshot 5 (TestDebug 2026-12-19): Array of String, Array of UDT, 2-D array [P]
Same DB3 plus `str10_arr2` Array[0..2] of String[10], `Static_1` Array[0..1] of "User_data_type_1", `matrix_int` Array[0..1, 0..2] of
Int (102 leaves, all equal to the TIA start values):
```
Array of String (ext 2, 32 B): u16 maxlen 10 | u16 element size 12 | offset 0x252 | t_com 0x454 | lower 0 | count 3   (both layouts step 12)
Array of UDT   (ext 5, 60 B, flags 0xda): u32 0 | offset 0x124 | t_com 0x478 | lower 0 | count 2 | classic size 10 | optimized size 12 |
                type RID 0x91000001 | 16 x 0
2-D array      (ext 3, 80 B, flags 0xba): u32 0 | offset 0x144 | t_com 0x48c | lower 0 | total count 6 | i32 lower[6] | u32 count[6]
                (innermost first: counts 3, 2); elements row-major, contiguous (Int)
```
Standard offsets chain: 0x454 + 3 * 12 = 0x478, 0x478 + 2 * 10 = 0x48c. Filler `00 8c` sits between str10_arr2 and Static_1.

## 5d. Snapshot 6 (Project4 = C:\Windows\Temp\simtemp\g0ltezf3.yaj, byte-identical) [P]
Adds `matric_bool` Array[0..1, 0..9] of Bool and `Static_2` Array[0..1, 0..1] of "User_data_type_1" (146 leaves, all equal to TIA):
```
2-D Bool      (ext 3, 80 B, flags 0xba): offset 0x2a6 | t_com 0x498 | total 20 | counts (innermost first) 10, 2
               optimized bytes 65 02 | 63 02: every row bit-packed from its own byte (2 bytes per row of 10)
2-D of UDT    (ext 6, 108 B, flags 0xea): ext 3 fields (offset 0x13c, t_com 0x49c, total 4, counts 2, 2) | classic size 10 |
               optimized size 12 | type RID 0x91000001 | 16 x 0 ; elements row-major
```
The classic size of matric_bool is 4 bytes (Static_2 starts at 0x49c), which fits rows padded to bytes (2 + 2) and also 20 packed bits
rounded to a word; the vPLC uses the row rule for both layouts [I]. An Array[0..3, 0..2] of Bool would decide it (4 bytes vs 2).
In `simtemp`, the other run folders hold older states (TestDebug 2026-12-19 14:48: 81 leaves; 00:39 / 00:50: 17 leaves).
Still open: arrays inside FB instance DBs (FunctionBlockPadding: separate classic / volatile / retain sizes).

## 6. The stored `Code` is a class-0x712 EncryptionData envelope [P][D]

`tools/omscode.py PATH/fatInt` parses it. The `Code` attribute (aid 0xa14) and `OptimizeInfo` (0x9e9) are **not raw MC7+** - they are the envelope the DLL registers as class **0x712 "EncryptionData"** (ctor `sub_1033BC40`, one `Data` blob aid 0x713), confirming the user's guess.

### 6.1 Envelope framing (every byte accounted for)
```
section 0 (header):  'ef be ad de' | u32 total_len(incl magic) | u32 version=1 | u32 n_sub=2 | u32 0x32 | u32 0x400 | u32 0
                     n_sub * { u64 key_id | u32 kind | u32 0 } | u32 s0_len | s0 (the session anchor, 60 B PLC / 96 B VPLC)
section k>0 (body):  'ef be ad de' | u32 index | u32 body_len | body
terminator:          'ef be ad de' | u32 index=n | u32 0
```
For this project every one of the 5 code blocks carries the **same two key ids**
`ac9be476cb324e65` (kind 0x104) and `7da155ea23bd52f2` (kind 0x101) -> one project-wide
key pair. **`body` after the key table is the session anchor s0, not the code** [P:
byte-verified on live sld traffic and on the mc7vm lab PLCSIM captures; the code rides in
the trailing sections, see 6.2].

### 6.2 The cipher: per-byte XOR with a session mask schedule [P: superseded every
key-cipher reading; byte-verified on six live sld download envelopes and on
payload-length series 30/32/48/64/96]

The payload is plain per-byte XOR with session-derived masks, position-preserving. Two
framings carry the same scheme:

* encoder style (what the codegen / sld download emits):
  `id0 = S32(32 B, per-encoder-instance constant) | ct[0:X]`, `id1 = ct[X:ctlen] | MAC(16)`,
  `X = (ctlen / 16) * 16`; `ctlen == plaintext length` (the payload carries its own footer/pad).
* at-rest style (the PLCSIM store writer):
  `id0 = ct padded to a 16-byte multiple`, `id1 = ct[ptlen:] | MAC(16)`.

The schedule is positional and stable within one encoder instance; each block (and each of
its Finalize emissions) uses a fresh instance. The schedule is anchored in the session
state wrapped by s0 - `s0 = KDF(key materials, 32-B process entropy)`, one-way. The masks
therefore cannot be recomputed from the envelope alone: a decryptor needs the schedule
record for the session (the real PLC keeps it in its key-store object) or a capture.

**vPLC implementation (this repo)**: `src/cpu.zig decryptEnvelope` consumes mask records
from the `ZOMSP_KEY_STORE` JSON under a top-level `"masks"` object, keyed
`"<s0 hex>:<id0 first-16 hex>:<id0 len>,<id1 len>"` with `{"m": masks-hex, "p": ptlen,
"s": "A"|"B"}`; a missing record rejects the block like an unknown key on a real PLC - no
cleartext fallback. `Cpu.mask_store` accepts the same JSON programmatically (tests/hosts).
Supply-side tools: `tools/mask_wrap.py` (wrap a plaintext store + emit records) and
`tools/mask_store_build.py` (build records from a wire + encoder-boundary capture).

### 6.3 Who decrypts, and where the schedule is
The real PLC unwraps its key-store object (which carries the session state), derives the
schedule, XORs the sections and hands the plaintext MC7+ to the compiler - the same shape
this repo's `bins2/*.bin` fixtures decode 100%. The key store is per-device state, not
part of the project files: the envelope alone is a key-availability wall, not a format gap.

### 6.4 vPLC consequence
A vPLC store can keep code as plaintext MC7+ (simplest) or re-wrap it in this 0x712
envelope for byte-fidelity with PLCSIM/sld. With `mask_wrap.py` + a mask store the vPLC
downloads, stores, re-reads and runs encrypted blocks exactly like a real CPU with its
key store; without a record the block is rejected with the same observable behavior as a
real PLC missing a key.

