# How a PLC stores and runs a downloaded program (evidence-tiered) and how to mirror it in the vPLC

Tiers: **[D]** read in the x86 vPLC 1200 DLL decompilation, **[F]** read in the ARM S7-1500 firmware decompilation,
**[P]** measured on the package files (`.app` of the lab project in /tmp/appx), **[T]** tested by running the DLL under unicorn,
**[I]** inferred (not proven), **[?]** not examined. The x86 reference is the DLL under emulation, not silicon.

## 1. Short answer

Yes, the PLC has its own storage model, and it is an **object store, not a memory image**:

* A download creates **typed objects in a tree** (`PLCProgram` -> `OB` / `FB` / `FC` / `DB` / `DataType` / `IArea` / `QArea` / `MArea`)
  and sets **attributes** on them. Code is just one binary attribute of a block object.
* Block **code is not stored as native code**. The MC7+ bytes are stored; the PLC compiles them (x86 DLL or ARM JIT, same front end)
  when the program is activated, into *work memory*.
* DB / instance **data is a typed blob**: three byte blobs (classic, retain, volatile) plus an *offset table* that says where each
  member lives. Code reaches data only through pointer slots that the PLC binds to windows of those blobs.
* I, Q and M are **objects too** (`IArea`, `QArea`, `MArea`) with the same value-blob shape; OBs name a process-image partition (`PIP`).
* Persistence: object tree -> load memory (internal NOR flash / memory card), retain blob -> retentive memory.

## 2. The download unit (what TIA/AX produces) [P]

`loadable.dat` in the `.app` is a protobuf list, one record per block (`tools/inspect_loadable.py` decodes it; 38 blocks in the lab app):

| field | meaning |
|---|---|
| 1 name, 2 number, 3 file (`B04@1_FB4.bin`), 4 size | block identity and code length |
| 5 (u64) | type-signature hash; **equal for all FBs of one interface** (`7508423bfad7f110`), different for FCs by signature |
| 6.3 (56 B) | `sig` = **InterfaceSignature** (see 3) |
| 6.4 * | callee / instance table: `{kind 1=FC 4=FB, index, 8-byte hash}` = exactly what `dllc.link_table` builds for `CALL_INDEX` |
| 6.5 | `OPT0 ... LITI ... INDE ... OPT1` optimize info (layout not decoded) [?] |
| 6.6 / 6.7 | long constants / IV (code and constants are AES-encrypted in the pfb; bins are the decrypted form) |

`OB123` (`defaultEntryFunction`) has 28 table entries of kind 4 (instances of B01..B15...). This is what `NADDR_INDEX_GRANT size idx hash` indexes:
`idx` is the instance index and `hash` is the FB type hash from field 5. That confirms the earlier inference [P]; the DLL itself still rejects the op (0x60/0) [T].

pfb/pfc members map 1:1 to block attributes (below): `sig`->InterfaceSignature, `code`->Code, `opti`->OptimizeInfo, `immLong`->LongConstants(+Encrypted, iv), `callee_list`->CalleeList.

## 3. Object model and attribute -> compiler-slot mapping [D]

Classes (name, class id, parent): `SWObject 0xa46 > DataInterface 0x9f3 > Block 0x9ea > { DB 0xa0e, FunctionalObject 0xa20 > FunctionalObjectWithDB 0xbba > { FB 0xa12, OB 0xa32 > CyclicOB 0xa50 / DiagnosticErrorOB 0xa51 / ProgramCycleOB 0xa57 }, FC 0xa13 }`,
`ControllerArea 0x9ed > { IArea 0xa23, QArea 0xa3d, MArea 0xa2a }`, `DataType 0x9fa` (`FBT 0xf5d`, `FCT 0xf5f`), container `PLCProgram 0x9d8`.
Fixed object ids under `PLCProgram` (id 3): IArea 0x50, QArea 0x51, MArea 0x52 (also seen at the firmware [F]).

`FunctionalObject` attributes with the byte offset inside the C++ object (the same offsets `eei_compile_block` / ARM `sub_31092C` read as the property array):

| slot | attribute (aid) | pfb member | used by compile |
|---|---|---|---|
| +0x20 | CalleeList (0xa1a) | callee_list | arg 7: callee/instance table (`link_table`) |
| +0x40 | Code (0xa14) | code | args 1,2: MC7+ bytes + length |
| +0x60 | InterfaceSignature (0xa1b) | sig | arg 6: interface header (slot counts) |
| +0x80 | LongConstants (0xa1f); +0xa0 LongConstantsEncrypted (0x1ffe) | immLong | args 3,4: auxiliary buffer |
| +0x00 | OptimizeInfo (0x9e9, on Block) | opti | args 8,9 |

Other block attributes: BlockNumber, BlockLanguage, KnowhowProtected, CRC, Binding, FunctionalSignature, AdditionalMAC, FailsafeBlockInfo, RegisterPassing, LocalErrorHandling, CompilerSwiches.
`OB` adds `InstanceDB`, `StartInfoType`, `PIP` (process-image partition), `MinRuntime/MaxRuntime/LatestRuntime`, `CallFrequency`.

**New and tested [T]:** the real 56-byte `sig` is accepted verbatim by the DLL as the header (`hdr`), with the same statuses as our synthetic all-`0x100` header
(AddMul, B01=111, B02, B03, B04=16, B05 checked; run was cut by a memory limit after 6 bins). Its layout (big-endian u16): `+12 = 40`, `+14 = 1`, then slot counts from `+16` (B04: `+28=5, +30=8, +38=1, +40=2, +42=6`).
The ARM check requires `+12 == 32` and per-field maxima (`<=0x40`, `<=0x20`, `<=6`), so the 1200 and 1500 variants of this header differ. A vPLC should pass the real `sig` instead of a synthetic header.

## 4. How data is represented [D, F]

Class `OMS_TypeSafeBLOB` (0x5fd; present in both DLL and firmware): `description_rid` (RID of the type description), `typeinfo_mod_time`, **`classic_blob`, `retain_blob`, `volatile_blob`**.
`FunctionBlockPadding_s` (0x606): `size_classic`, `size_retain`, `size_volatile`. `SimplePadding_s`: `size_classic`, `size_nena`.

Offset tables (`OffsetInfo_*`: PlainMember, PlainMember_Bool, StructMember, StructMember_Bool, MultiInstanceMember):

| field | meaning |
|---|---|
| `accessability` | optimized vs standard access |
| `section` | which blob: classic / retain / volatile |
| `offset`, `bit_offset` | byte (and bit) position inside that blob |
| `t_com_offset`, `t_com_bit_offset` | **classic absolute offset** seen by PUT/GET and `DB1.DBW4`-style access (only meaningful for standard-access data) |
| `offset_classic / offset_retain / offset_volatile` (+ `offset_nena`) | per member, offset in each section for multi-instance members |

`DB` attributes: `ValueActual` (0x9f6, the live typed blob), `ValueInitial` (0x9f4, load values), `ValueInitialDelta`, `InitialChanged`, `KeepActualValues`, `ClassicRetain`, `ReadOnly`, `StructureModified`,
`DescriptionRidRef` (-> `DataType`/offset description), `ChangeCounter*`. `ControllerArea` has `ValueActual`/`ValueInitial`/`TagsCount`.
FB instance data is the same thing: `FunctionalObjectWithDB` owns an instance DB (`InstanceDB`); in compiled code the instance appears as parameter `this` of type `B04.$PRG` (pfb `params`: size 384, pointer slot 4).
Sizes/pools: `LoadMemorySize` (LMSize/LMUsedSize), `WorkingMemorySize`, `MemSizeCode/Data` (+Used), `MemRetainSize/UsedSize`.

## 5. Download, store, activate [F, partly D]

Firmware "download:" handler (OMS object-tree download) does, in this order: class allowed? parent valid? object protected? -> **begin transaction** -> create object -> `set_rid` / `checkRID` -> `begin_set_variables` / `set_variable` / `end_set_variables`
-> **add object to a passive tree** -> on success the passive tree is activated; "persistent object follows non-persistent" is rejected. Compile errors surface as `MC7+ compile error (64 bit format)`
(status word = error<<56 plus offset, same packing as the DLL's EDX:EAX) on class `DataInterface`/`FObj`. `FObj` is the functional-object file; its attribute setter calls the compile entry `sub_31092C`,
which (a) validates the header, (b) reads slots 0x20/0x40/0x60/0x80, (c) calls the ARM compile front end `sub_34E3E8` and returns the 64-bit status. This is the same call shape as `eei_compile_block` in the DLL.
Persistence: `UploadStore`, `StoredObjects`/`MaxStoredObjects`, NOR page/block primitives (`NorWrPhyPage`, `NorErasePhyBlk`, ...), "Internal/External Load Memory" in the file browser.

## 6. How the JIT pulls the data [D, T]

1. Activation compiles each block: Code + CalleeList + InterfaceSignature + LongConstants -> record stream (our `dllc.walk_stream`) or ARM code. Output lives in work memory.
2. Calls are `CALL_INDEX` (index into CalleeList, checked against the 8-byte hash), `ADDOFF_GRANT`, `CALL_EXECUTE`, `CALL_FRAME_CLEAR`; pointer slots are bound by `NADDR_*` templates.
3. Data windows are granted from the *blobs* (`size`, `idx`, `hash`, type, offset). The vPLC 1200 build wires only `NADDR_DIRECT_GRANT` (local frame); `NADDR_INDEX_GRANT` (template 1123) is rejected there. The 1500 is expected to implement it [I].
4. Everything is big-endian in slot storage [D,T]; the Z7 shm is big-endian too, so no swap is needed between VM and S7 access.

## 7. What is not known [?]

* Byte layout of the passive/active tree on flash (page format, compression, encryption of persistent objects).
* The wire encoding of `ValueActual` for a given DB beyond the blob names (aid 0x6110 type tag only).
* The `OPT0/LITI/INDE/OPT1` payload, the exact ARM-side NADDR_INDEX_GRANT semantics, and where the ARM binds instance blobs (only the compile call was traced).
* The firmware was grepped and spot-read, not fully traced; no dynamic data from a real S7-1500.
* zOMSp's current `ZOMSP_PROGRAM_FILE` upload is a demo (`ZOMSPSIN` sine table, function 0x556/0x57c streaming); it is **not** an MC7+ block download.

## 8. Design for the vPLC (proposal; not implemented yet)

```
zOMSp (CreateObject / SetMultiVariables / streamed binary attr)
   -> ObjectStore (Zig, new)            load memory  : plc_load.mem  (object tree, per-object attrs, change counters; file = flash stand-in)
        PLCProgram{OB,FB,FC,DB,DataType,IArea,QArea,MArea}
   -> activate(): passive tree -> compile (strict DLL rules) -> WorkMemory (records / x64 code, keyed by block+ChangeCounter)
   -> DataMemory (z7 shm, I@0 Q@65536 M@131072 T C DB n @327680+n*65536, big-endian)
        DB n  classic blob  = z7 DB n (so PUT/GET, OMSp absolute and symbolic access see the same bytes)
              retain blob   = plc_retain.mem, loaded at start, saved on STOP/power-off
              volatile blob = shm-only, zeroed at start
        OffsetInfo table from DataType -> symbols.zig (z7) for symbolic read/write and for NADDR_INDEX_GRANT windows
   -> scan: read inputs (PIP) -> run OBs via VM (3 backends) -> write outputs (PIP)
```

Concrete steps, smallest first:
1. `ObjectStore`: parse `loadable.dat` + pfb/bin into Block/DB objects (this doc's tables), persist as a flat file, reload on start.
2. Header: use the real `sig` for compile (done for DLL tests; Zig compile still takes slot counts from the bins corpus defaults).
3. DB blobs: allocate classic/retain/volatile from `FunctionBlockPadding_s` sizes; map classic to z7 DB n; implement `NADDR_INDEX_GRANT idx` as "window into instance blob idx" (already a marked extension).
4. IArea/QArea/MArea objects backed by z7 I/Q/M; `PIP` partitions copy per OB cycle.
5. zOMSp: CreateObject/SetMultiVariables write into the store; a download transaction commits atomically (passive tree swap), then recompiles changed blocks.
