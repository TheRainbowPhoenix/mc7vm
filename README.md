# mc7vm - MC7+ virtual machine in Zig

**Toolchain: Zig 0.17.1 exactly** (pinned in `build.zig.zon` via `minimum_zig_version`; the code uses the 0.17 `std.Io`,
unmanaged-container and `@Int` APIs and will not build on older compilers).

    zig build            # mc7run CLI (zig-out/bin) + libmc7vm.so (C ABI)
    zig build test       # decoder, compiler, interpreter, native backend vs DLL corpus

## What this is

A port of the Python MC7+ toolchain/VM to Zig that follows the **real x86 PlcSim vPLC DLL** as reference:

* The DLL's "JIT" is a *threaded-code compiler*: `mc7p_compile_block` emits a **record stream** (u32 words) plus
  operand **blobs**; the interpreter dispatches `handler_table[template_id](blob)` from a 1174-entry table.
  mc7vm emits **the same record stream** (same record classes, same template ids, same 0x400-byte chunking with
  0xff chunk links and pointer slots, same blob/descriptor layout, same label/jump records) and runs it through a
  handler table **keyed by the same template ids**. The ids and per-type/per-condition selectors are generated from the
  DLL's own metadata (`src/gen/tmpl.zig`, `src/gen/enc.zig` <- `tools/gen_tables.py`).
* Handlers are DLL x86 code in the original and cannot be shipped, so they are reimplemented per template id.
  Every handler is checked against *vectors recorded from the real DLL interpreter* (see Evidence).

## Layers

| file | role |
|---|---|
| `src/decode.zig` | MC7+ bytecode -> statements/operands (port of zymatik disasm; 4132 programs, 0 mismatches vs Python) |
| `src/select.zig` | template-id selection (operator x type x condition) from the DLL metadata |
| `src/compile.zig` | statements -> DLL record stream + operand blobs (`mc7p_compile_block` equivalent) |
| `src/vm.zig` | template handler table + reference record-stream interpreter ("threaded" / slow path) |
| `src/backend.zig` | backend interface: `threaded` (reference, parses blobs each call), `predecoded` (fast interpreter), `x64` |
| `src/x64.zig` | x86-64 native JIT (mmap RX): native control flow, each template = call of its handler; ARM = add an emitter with the same contract, `Module.load` falls back to `predecoded` on other hosts |
| `src/mem.zig` | memory provider: z7 flat layout (I @0, Q @65536, M @131072, timers/counters/DBs after) + big-endian local frame (area 0x86); `host` hook for areas the VM does not own |
| `src/capi.zig` | C ABI: `mc7vm_load / mc7vm_run / mc7vm_free / mc7vm_template_implemented` on a z7 flat image |
| `src/main.zig` | `mc7run` runner for compiled MC7+ files (`--backend threaded|predecoded|x64`, `--z7 image`) |

Proxy / stub points (same idea as z7 and the uvm32 model): the VM only talks to a `Memory` provider and to the handler
table. `vm.overrides[template_id] = handler` replaces or adds any template (forward it to a frontend such as the
zymatik vPLC, a custom PLC, or a test double); `Memory.host` serves areas the VM does not own (DBs, peripherals).

## Evidence (all against recordings of the real x86 DLL, emulated with unicorn - not silicon)

Corpora in `tests/data` (regenerate with `tools/gen_ops_corpus.py`, `tools/gen_progs.py`, `tools/gen_bins_corpus.py`, `tools/gen_gps_corpus.py`, `tools/gen_decode_ref.py`;
they need the zymatik repo, unicorn and the DLL image).

* **Compile**: 5362 per-operator/type programs + 15 whole programs. For every program the DLL accepts and Zig accepts, the
  record stream is word-for-word identical (0 mismatches; jump pointers/area pointers normalised). Blob mismatches: 4 ops
  programs (F_MUL, F_SR) and 2 whole-program cases (one backward-JMP blob is 1 word long in Zig; a CONVERT byte-type code).
  Multi-chunk programs (m_big100/m_big200) run correctly through the 0xff chunk links; their raw DLL stream cannot be
  captured linearly so only execution is compared.
* **Rejection**: Zig refuses 1853 of the 4069 programs the DLL refuses (those with no template for the type). The other
  2216 are *accepted by Zig but refused by the DLL* because operand-kind checks (compile statuses 6/7/12/16/19) are not
  modelled. This is deliberate per the standing rule: operations the Python VM accepts but the real x86 lacks stay accepted.
* **Execution** (vector = one input memory image + RLO -> output image + RLO + fault, recorded from the DLL interpreter):
  - ops corpus: **22598 / 22598 vectors exact (100 %), 119 / 119 operators fully exact** (F_CMP/F_MUL/F_SR vectors are run under three F_SET_DSIG signatures)
  - whole programs (bins2 lab programs b01..b13 + control micro-programs): **276 / 276 vectors exact, 14 / 14 programs**
  - GPS lat/long -> UTM (`ST_GPS_UTM.st`, 17 points, every frame byte of members and temporaries): **51 / 51 (3 backends)
    bit-identical to the real x86 templates** (`tests/data/gps_corpus.jsonl`, regenerate with `tools/gen_gps_corpus.py`)
  - reference bins (`bins2/*.bin`, 38 TIA-compiled units, `tests/data/bins_corpus.jsonl`): the DLL **refuses 38/38** (their operand
    kinds - NADDR, slots, DB/pointer forms, calls - have no x86 template in this DLL build) and Zig agrees (38/38 refusals,
    0 disagreements); so the bins cannot serve as execution vectors. The same programs rebuilt from IR (b01..b13) are the
    executable whole-program corpus above.
  - threaded, predecoded and x64 (native JIT) backends give identical results on all of it.
  Exact families: bit logic, edge ops, integer + float arithmetic (DLL quirks: denormals-are-zero, -0.0 -> +0.0, canonical
  NaN, MIN/MAX NaN rule), compares, IN_RANGE, SEL, LIMIT, all shifts/rotates incl. SLQ/SRQ/RLQ/RRQ, SWAP, MOVE, block ops
  (ADD/SUB/MUL/DIV/AND/OR/XOR/MOVE/FILL_BLOCK with count clamp), ST/A_ST/ST_LD, BIT ops (SET_BIT/ST_BIT/ST_BLOCK/STN_BLOCK),
  GET_SLICE/SET_SLICE, OFFSET_FOR_INDEX family (4 variants), IEC counters (CU/CD/S/R_IEC, CV, PV), CRC16/24/32 (real tables), F_CMP/F_MUL/F_SR/F_TRMOVE_BLOCK, jumps/labels/
  JMP_CMP, RET/RET_RLO, backward-jump loop template, 0xff chunk links, F_GET_DSIG/F_SET_DSIG (real context state), GET_ERRORID/GET_STACK_*/STATION,
  and the math family SQRT/SQR/LN/EXP/SIN/COS/TAN/ASIN/ACOS/ATAN/FRAC/POW_R/ROUND/CEIL/FLOOR/TRUNC (whole-program level).
  Transcendentals are computed in software `f128` and rounded once (`src/xmath.zig`): the host libm / Zig's musl-derived std
  differ from the DLL in the last ulp (found by the GPS test), this does not. No libc is linked.

### Windows
`zig build -Dtarget=x86_64-windows` produces mc7run.exe, mc7cpu.exe, mc7plc.exe and mc7vm.dll (python/mc7vm.py finds the DLL in
zig-out/bin). Platform code is in `src/os.zig`. The x64 JIT generates Microsoft x64 code on Windows (args in rcx / rdx, 32-byte shadow
space); the same generator is exercised on Linux through backend kind `x64_win64` (capi kind 3). The Windows binaries are
cross-built and the Win64 code path is tested on Linux; they have not been run on a Windows machine here.

### Known gaps (honest list)

Not exact / not implemented (handlers return `Unimplemented`; stub them via `vm.overrides`):

* **TIA-style system calls, strings, status bits (this round; details in `docs/MC7PLUS_PARITY.md`).** `CALL :Block_SFC|SFB idx number`
  runs TIME_TCK, RD_SYS_T and Program_Alarm (SFB 108 -> control-block event ring -> zOMSp alarms); other numbers go to
  `CallHost.sys` (RDREC / TSEND have no handler yet). STR_LEN / CONCAT / LEFT / RIGHT / MID / FIND / INSERT / DELETE / REPLACE (String)
  and *_OK are checked against the DLL (`tools/diff_str_fn.py`, `tools/diff_ok.py`, 0 mismatches). Struct move / compare
  (`tools/diff_struct.py`) and a base set of the NADDR family (`tools/diff_naddr.py`) also match the DLL. Open: WString,
  STR_CHAR / GET / SET, UDT type layouts for the struct ops, the rest of the addressing family and Variant. The DLL's own handlers are Siemens x86 code:
  they were not copied; each handler is written from the template's behaviour and checked against the DLL under unicorn.

* **CRC16/24/32 are now the real ones.** The DLL fills its three 256-entry tables (0x433117f0 / 0x43311bf0 / 0x43311ff0) at load with
  the generator `sub_102613F0(width)`; polynomials **0x4EAB (16), 0x5D6DCB (24), 0xF4ACFB13 (32)**, MSB-first, no reflection, no final
  xor, running value = current dest. The worker is `sub_10260F80` (templates 1056..1061). The emulated harness now runs the generator,
  and the Zig VM matches all 720 vectors; the earlier "tables read zero" oracle mode (`crc_zero_tables`) is gone. Quirk found on the
  way: the START operand is read *unsigned* for 1/2-byte types (SInt -128 = 128) while the length is signed.
* **Fail-safe operators (F_CMP, F_MUL, F_SR, F_TRMOVE_BLOCK) recovered from the DLL** (templates 0x446-0x449 / 0x44A.. / 0x456 / 0x460-0x461):
  they are "signature arithmetic" over constants kept in the execution context at tls+0x108+0x46..0x69, which **F_SET_DSIG** (template
  0x426) fills from a 64-bit signature `S`: ctx[46]=S, [4e]=S^0xffffffffffffff00, [56]=S+[4e]+0x100, [5e]=lo(S), [62]=lo(S)^0xffffff00,
  [66]=[62]+lo(S)+0x100; **F_GET_DSIG** (0x427) returns ctx[46]. (Earlier "F_SET_DSIG is a no-op" was wrong - it has no frame effect, but
  it changes every later F_ result; this also contaminated the first corpus, which is now regenerated with the context cleared per vector.)
  The state lives in `Memory.f_ctx` (persists across runs, like the DLL's per-thread context); `vm.fSetDsig(&mem, S)` sets it.
  F_MUL: `((A+K)a+(B+K)b+C-(D+K)K-ab)*0x10dfc0e3+0x146` (64-bit: `*0x091f737d10dfc0e3+0x153`), operands a,b + 4-word parameter block;
  F_SR / F_CMP / F_TRMOVE_BLOCK (`dest[i]=V+0x264+(A[i]-K)+B[i]`, sequential so overlapping arrays behave like the DLL) are in `vm.zig fOp`.
  These are exact on every corpus vector (DInt and LInt, 3 signatures). Evidence tier: unicorn emulation of the DLL, not silicon;
  the *meaning* of the constants (what the F-system does with the signatures) is not interpreted, only reproduced.
* **EXP / POW_R / ASIN / ACOS error cases** abort the whole block with the destination untouched (observed on the DLL via
  the b04 program: after `EXP(1e6)` nothing else in the block runs). Modelled with `error.Abort` mapped to an orderly return.
* The corpus only covers **119 of the 333 template families**; the other 214 (NADDR*/MOVE_NADDR*, string ops, timers TON/TOF/TP,
  CALL*, MUX, XCHG, F_AND/F_OR..., IF_LEV/FAM, THROW, ...) have no execution vectors and no Zig handler yet (the Python VM
  implements them). Their records compile where the DLL compiles them; at run time they fault with `Unimplemented`.
* Compile-time operand checks (statuses 6/7/12/16/19) are not modelled (Zig accepts ~2216 programs the DLL refuses on
  purpose); blob mismatches remain for 2 programs, one CONVERT byte-type code (b03) and one backward-JMP
  blob (b05, 1 word shorter in the DLL).
* DLL jump behaviour: the compile step does not link conditional jumps (class 0x0f unconditional even for JMPN / cond
  jumps), so the GPS IF/ELSE is followed from the real compare result in segments, exactly like the x86 harness
  (`tools/x86_oracle/utm_diff.py`). Also the Python assembler emits a literal `0.0` as a bare `30` byte with no payload; inside
  a whole program the following opcode byte is then taken as payload by every decoder (including the DLL) - the GPS corpus
  compares against a zeroed slot instead.
* Python-side open items (B06 dynamic indexing, B13 string-vs-constant compare, B09/B10/B14 call ABI) are unchanged.

## Usage

    zig build
    ./zig-out/bin/mc7run --backend x64 --const consts.bin block.bin
    # C: mc7vm_load(2, code, n, consts, m) -> module; mc7vm_run(module, flat, flat_len, local, local_len, max_steps, &io)

## Wiring the VM to Python, z7 and a vPLC (working example: `examples/gps_z7_demo.py`)

```
 z7 / S7 server  --(mmap file "s7_plc_shm", z7 storage layout)--+
                                                                 |  same bytes, zero copy
 Python vPLC glue (python/block_runner.py) --ctypes--> libmc7vm.so (x64 JIT) -- areas 0x81/82/83 resolved inside the image
        |                                                           %L frame (area 0x86) = caller-owned bytearray
        +-- Zymatik toolchain: ST/SCL -> IR -> assemble_ir -> (code, consts)
```

* **Storage** - `mc7vm.Z7Image.open('s7_plc_shm', max_dbs)` maps the file z7's `storage.zig` maps (I @0, Q @65536, M @131072,
  T @196608, C @262144, DBn @327680+n*65536, S7 big-endian). z7 and the VM see the same bytes; `Z7Image.get/put/read/write`
  give typed access for the "outside world" (an S7 client, a Python vPLC, tests).
* **Program data** - like the DLL, a block's instance/static/temp data is its `%L` frame (`BlockRunner.frame`, kept between
  scans = PLC statics). `bindings` map frame members to z7 locations (`(frame_off, size, 'in'|'out'|'inout', area, db, byte)`);
  `scan()` copies inputs z7->%L, runs, copies outputs %L->z7. Operands that the code addresses directly as %I/%Q/%M run natively
  on the image (no copy). There are NO direct DB/DI operands in the VPLC (the DLL rejects areas 0x84/0x85/0x87 at compile time):
  real block data is reached through pointer slots, see "Real operand forms" below.
* **Control flow** - the DLL-faithful compile step does not link conditional jumps, so `block_runner.basic_blocks` splits the
  IR at JMP/LABEL, each basic block is one `mc7vm` module and Python takes the branch from the RLO the VM returns (JMP on RLO /
  not RLO / always, RET). BR/OV/OS-conditioned jumps need the status word exported by `mc7vm_run_ex` (not done yet).
* **Fail-safe state** - `Plc(lib)` owns the F_SET_DSIG context (`mc7vm_state_*`, `mc7vm_run_ex`); one per virtual PLC.
* **Calls between blocks** (FC/FB calls, CALL templates) are not in the VM: the glue is where they go - run the callee's
  BlockRunner between the caller's basic blocks and marshal parameters through bindings (or stub them with `vm.overrides`).
* `python3 examples/gps_z7_demo.py` (needs `ZYM_ROOT` = zymatik checkout and `zig build`): writes lat/lon into DB1 through a second
  mapping of the shm file ("z7 side"), scans, reads UTM back, and compares every output byte to the real x86 templates:
  17/17 bit-identical; ~5,500 scans/s including Python glue.

### Correction (GPS test)
The earlier "GPS = 51/51" only proved DLL == Zig == Python, not that the program worked: `tools/x86_oracle/utm_diff.py::legalize`
re-packed the ST compiler's raw-bit float constants (`a := 6378.137` is already an LWord of IEEE bits) as doubles of those bits, so
`a`, `e1`, `k0`, `N0` were ~4.6e18 and E/N came out NaN on every implementation. Fixed (constants kept as raw bits);
`gps_corpus.jsonl` regenerated; E/N are now real UTM values (Eiffel tower: zone 31, E 448252.0, N 5411955.0) and the three
implementations still agree bit-for-bit.

## Real operand forms (recovered from the DLL, verified against it)

The earlier DB/DI model (areas 0x84/0x85, descriptor `0x6x`, area `0x1000+n`, V->0x85) was our invention and has been **removed**.
What the x86 VPLC (and the real TIA compiler's output) actually does:

| form | wire / text | blob encoding (compile.zig == DLL, `tests/slots_test.zig`) |
|---|---|---|
| native slot `@SL.SlotNN.n` / `@SB.SlotNN.n` | `0x40..` slot operand | descriptor `0x5s`, payload = ctx byte offset: SL base 0x78/0x98/0xd8/0x158 (Slot8/16/32/64) + n*size; SB base 0x856/0x896/0x916/0xa16 |
| `@SG.Slot32.n` | | descriptor `0x04`, payload `0x93000000 | n` (the DLL drops SG for other widths) |
| pointer-slot indirect `[@PB.n + bit]` / `[@PL|PG|PC.n + bit]` | `0xE0..0xF8` indirect operand | descriptor `0x7s`, payload `0xB8000000|n` (@PB) or `0xA8000000|n`, then the BIT offset; the fast form `0x9s` (ctx offset of the slot, bit offset) appears in real compiler output |
| dynamic `[@PB.n + @SL.k]` | | descriptor `0x6s`, payload slot word + index word (`0xa3` @SL.Slot32 / `0xb3` @SB / `0x93` @SG); `0x8s`: ctx offset of a BE bit index |

* A **pointer slot** is a 52-byte struct in the DLL's per-thread ctx (`@PB.n` = ctx+3350+52n, `@PL/@PG/@PC.n` = ctx+456+52n): flag
  0x40 = bound, 0x80 = read-only (writes fault), +8 size, +16 base host pointer.  Native slot storage and slot data are S7 big-endian
  (confirmed by running the real interpreter).  In the Zig VM: `Memory.pslots[]` / `Memory.bindSlot(class_a, n, window, ro)`, native
  storage `Memory.native`, globals `Memory.sg`.  The bit offset is in BITS (`[@PB.4 + 96]` = byte 12).
* What the DLL does NOT have (so neither do we): direct DB/DI/V/P areas, DBPI operands, `LD_STW/A_STW/O_STW/X_STW/GET_STW/SET_STW/JMP_STW`,
  jumps on BR/OV/OS.  Ops it does not handle stay unhandled.  Bit-sized (Bool) indirect operands and 64-bit slot forms are silently
  dropped by the DLL's compile; the corpus records those as DLL-rejected and they are not accepted.
* Real compiler blocks: `Acc` (FB, statics via `[@PB.4 + n]`) and `AddTwo` (FC) from the standalone TIA compiler compile to the same
  record streams and blobs as the DLL and execute bit-identically (`tests/slots_test.zig`).  A block's final `RET TRUE` is the real
  RET record (`0x0b..`, template 0x330, skip word 0 when last, 2 otherwise) and RETURNS ITS OPERAND AS RLO (verified: `RET %M0.0`).
* **Call link context (solved, not yet implemented in Zig).**  `Main`/the OB use `CALL_INDEX n <hash>`, `ADDOFF_GRANT @PC.4 @PB.4 64 16`,
  `CALL_EXECUTE`, `CALL_FRAME_CLEAR`, `@SC` call-frame slots and `NADDR_INDEX_GRANT{WRITE} ... @PC.4 B#16#8B` (0x8B = DB_Volatile).
  The DLL rejected `CALL_INDEX` (status 16) only because `mc7p_compile_block` needs a **callee table in its 7th argument**
  (`state->source_meta_1`): BE32 total size, then 12-byte records {kind byte @+4 (2/18, 3/19, 4, 5 -> template 0x46f/0x46e/0x471/0x470),
  BE u16 id @+6, 8-byte identity @+8 whose GF(2)-linear hash `sub_101F3110` must equal the CALL_INDEX hash operand}.  `tools/dllc.py`
  (`link_table`, `hash_preimage`) builds it; with it the real `Main` block compiles on the DLL oracle (58 stream words, calls are
  ordinary records: class 8/9/0xa).  The Zig compile/VM does not implement CALL_INDEX / ADDOFF_GRANT / CALL_EXECUTE / CALL_FRAME_CLEAR /
  NADDR_INDEX_GRANT yet, and the DLL-side semantics of CALL_EXECUTE need the CPU executive's block table (not in the oracle).
* **Floats / denormals (resolved).**  Per-op rules recovered from the emulated DLL: DAZ flushes to a *signed* zero (1/-denormal = -inf);
  ADD/SUB read their inputs raw (no DAZ); CONVERT float sources are raw; MUL/DIV/compare/etc. use DAZ'd reads; results are canonicalised
  (FTZ, -0 -> +0, NaN -> +qNaN).  `tests/data/denorm_corpus.jsonl` (2557 vectors, Real/LReal ADD SUB MUL DIV NEG ABS SQRT) is exact.
  Compare and CONVERT are not in that corpus yet.  (Evidence tier: unicorn's x87/SSE, not silicon.)
* **Statement flags / control flow, as the DLL does it.**  RET returns its *operand* as RLO (`RET TRUE` -> 1, `RET %M0.0` -> M0.0; skip word 0 if
  last statement else 2).  `{ENO}` sets bit 31 of the blob header and makes RLO := "no overflow" after the op (verified: ADD/SUB/MUL Int,
  MOVE; floats unverified, always "ok").  Backward `JMP` is record class 0x0c / template 977: blob `[sac, absolute target]` (preceded by one
  unwritten word); the handler stores blob[0] as the statement id and returns blob[1] as the next record pointer.  A bad pointer-slot
  access (unbound slot, window overrun, write to a read-only slot) is a reported DLL error and aborts the block (`error.Abort`), it is not a
  machine fault.
* **Corpora** (all generated from the DLL oracle by `tools/gen_*.py`; every test runs on the threaded, predecoded and x64 backends):
  `ops_corpus` 22598 vectors / 119 operators; `progs_corpus` 276; `slots_corpus` 440 programs (blob + stream + vectors exact; 138 DLL-rejected
  forms recorded); `denorm_corpus` 2557; `ctl_corpus` 20 programs (OFFSET_FOR_INDEX*, dynamic `[@PB.4 + @SL...]`, ENO, conditional jumps, a counting
  loop; blob + stream + vectors exact); `bins_corpus` 8 real blocks.  Generator caveat: a second `compile` on the same `Vplc` mis-resolves absolute
  jump targets, so jump programs run their vectors on the stream of the first compile (`dllc.vplc(fresh=True)` between programs).
* **Known gaps (honest list).**  `bins_corpus` B06 (dynamic indexing + loops, 510 bytes) fails 0/12: the DLL compiles it with status 0 but an *empty
  stream*, i.e. it silently drops something the Zig compiler accepts; the offending statement is not isolated yet.  Compile-level diffs in
  bins B03/B05 (blob length off by one) are reported, not asserted.  Not implemented: CALL_INDEX / ADDOFF_GRANT / CALL_EXECUTE /
  CALL_FRAME_CLEAR / NADDR_INDEX_GRANT / `@SC` / `@PC`; JMP_BOOL / JMP_CMP / JMP_IN / LD_OK semantics.  The ARM firmware
  (`CPU1500_main.fw.c`) has not been analysed.  STW ops (`LD_STW`...) and BR/OV/OS jump conditions are Python-VM extensions (no VPLC templates).

## Running a PLC program standalone (host-level linking, pointer-slot data)

`src/prog.zig` runs a whole *program* the way a PLC scan does, on top of the straight-line modules the DLL-faithful
compiler emits.  `mc7plc` is a standalone cyclic runtime around it: no Python at run time.

    python3 examples/gps_pkg.py gps.json                  # ST_GPS_UTM -> OB1 + FB_GPS_UTM package (needs zymatik, build time only)
    zig-out/bin/mc7plc gps.json --shm /tmp/s7_plc_shm --cycle-us 1000      # --cycle-us 0 = free run
    python3 examples/gps_live.py --cycle-us 1000          # the "outside world": writes lat/lon to DB10, watches UTM follow

* **Package** (JSON; `python/pkgbuild.py` builds it from IR): blocks, each a list of basic blocks ("nodes": code + constants +
  terminator `next | jmp(cond, to) | ret | call`).  Control flow is executed by the host between nodes because the DLL
  compile step does not link conditional jumps.
* **Data.**  Block data uses the real form: the FB's static/in/out members are `[@PB.4 + bit]` and the executor binds the instance DB
  window to pointer slot @PB.4 per call (`Open(db)` binds @PB.5).  Compiler temporaries stay in `%L`.
* **Jumps.**  RLO, !RLO, always map to the real JMP / JMP_BOOL.  **BR/OV/OS jumps are a Python-VM extension** (`Ctx.br/ov/os`): the
  VPLC has no status word and no JMP_STW.
* **Calls.**  Host-level scheduler, **not** the DLL's CALL_INDEX machinery: fresh zeroed callee `%L` per call, explicit copy-in/out
  lists (L/I/Q/M/DB/DI) done by the host, instance DB bound to @PB.4 per call, depth limit 16.
* Scan cost is one `Program.scan(flat)` over the z7 file mapping.

### Evidence tiers (read this)
| piece | evidence |
|---|---|
| straight-line ops | same templates as the DLL; ops corpus vectors vs the emulated x86 interpreter |
| native-slot and pointer-slot operands (`@SL/@SB`, `[@PB.n+bit]`, `[@PB.n+@SL.k]`) incl. real Acc/AddTwo blocks | compile output (blobs) and execution compared to the emulated x86 DLL: `tests/slots_test.zig` (corpus `tests/data/slots_corpus.jsonl`) |
| GPS program | 17/17 bit-identical to the x86 templates, now with `[@PB.4 + bit]` data access (`prog_test.zig`, `tests/test_gps_prog.py`) |
| CALL_INDEX / ADDOFF_GRANT / CALL_EXECUTE / CALL_FRAME_CLEAR / NADDR_INDEX_GRANT / @SC / @PC | **not implemented in Zig**; the DLL compiles them once given the callee table (`tools/dllc.py link_table`); semantics of the executed records still to be traced |
| BR / OV / OS values and jumps on them | **Python-VM extension**; hand-derived tests only |
| host call frames / copy lists | **host-level scheduler**; hand-derived tests |
| performance | native `mc7plc`, ReleaseFast, GPS program with a real coordinate (Paris): ~108 us/scan on this 2-core cloud box (lat=lon=0: ~24 us); re-measure after this change |

Run all tests: `zig build test` (Zig corpora + GPS program + real-form operand corpus), `ZYM_ROOT=... python3 tests/test_prog.py`, `python3 tests/test_gps_prog.py`.

## Status after the bins sweep (evidence: x86 vPLC DLL under unicorn, not silicon)

- bins corpus 72/72 on threaded/predecoded/x64 (B06 resolved: the "empty stream" was a chunked-stream capture issue in the generator; real fixes were class 0x0d/0x0e conditional backward jumps and RET semantics).
- ops corpus 123/123 operators, 23146/23146 vectors on all backends (new: FILL_BOOL_BLOCK, MOVE_BOOL_BLOCK, FIND_FIRST_BIT_SET; out-of-area bits are dropped like the DLL).
- **RET oracle quirk**: the DLL's compiled RET skip word is not reliably written, and statements after a taken RET keep running on the oracle. `vm.ret_oracle` (default false = a taken RET leaves the block) makes the VM follow the skip word exactly; the DLL-corpus tests set it true.
- `{ENO}`: ENO flag = `flags & 8`; after the op RLO := "no overflow" (verified for Int ADD/SUB/MUL and MOVE; float ENO unverified).
- CONVERT SInt type code is 0. MOVE_BOOL has no type param (selector 1). *_BOOL_BLOCK count type is ignored (selector 1); FIND_FIRST_BIT_SET selects on its second type.
- `src/gen/verdicts.txt`: recorded DLL compile rejections (status/detail) per type combination. It is overfit to the recorded combos; unseen combos are still accepted.
- `mc7run --trace` prints `pc word rlo` per record.
- Known gaps: CALL_INDEX / ADDOFF_GRANT / CALL_EXECUTE / CALL_FRAME_CLEAR / NADDR_INDEX_GRANT / @SC / @PC (compile only; CALL_EXECUTE needs the CPU block table, absent from the oracle); JMP_BOOL/JMP_CMP/JMP_IN/LD_OK semantics; cmp-jump classes 0x12/0x13; F_MUL/F_SR DInt/LInt operand descriptor nibble (4 blob mismatches); b13 STR_COPY wrongly rejected; progs `m_ret` skip word (oracle garbage); ARM firmware not examined.

## Status after the strings / jumps / loads sweep (evidence: x86 vPLC DLL under unicorn, not silicon)
Done and verified against the DLL: STR_COPY and LD_CMP_STR (String operands, desc 0x09), JMP_BOOL / JMP_CMP / JMP_CMP_IN (class 0x12,
RLO untouched), JMP_IN (stores return address) and JMP_OUT (on the oracle always aborts: address outside `code_window`), LD_OK,
float `{ENO}` (RLO = 0 after the op), F_MUL/F_SR operand-descriptor rule, `b13` STR_COPY compile. Corpora: `strs_corpus.jsonl`, `ctl_corpus.jsonl`.

Still NOT implemented (honest gaps):
- CALL_INDEX, CALL_EXECUTE, CALL_FRAME_CLEAR: need the CPU block table, which the oracle does not have. Compile only.
- ADDOFF_GRANT / NADDR_INDEX_GRANT: handler semantics decoded from the disassembly (bound check, off&7 -> error 0x252d, 52-byte slot copy with
  base += off) and the DLL compiles the `@PL` form; the VM does not yet execute it (use `Memory.bindSlot` host-side). `@PC` destination is
  dropped by the DLL compiler. `@SC`/`@PC` operand forms are rejected by our compiler.
- `m_ret` skip word differs from the oracle (uninitialised memory there). Verdict table (`src/gen/verdicts.txt`) is fitted to recorded combos.
- Const-string compares abort on the oracle (const pool unbound); JMP_OUT cannot be checked beyond the abort.

## Status after the call / pointer-slot / verdict / const-string sweep

Evidence tiers: "x86 reference" = the vPLC 1200 DLL executed under unicorn (not silicon). Items marked MODEL are not verified against it.

**Capture re-check.** The `dllc.walk_stream` truncation was real, so every earlier "the DLL drops X" claim was re-run with a fresh Vplc and the fixed
walker (JBS slot-bool, `@SL.Slot32` LD_OK, JMP_IN `[@PB.4+0]`, ENO slot Real, RET_BBOOL/RET_GLOBAL/RET_RLO_GLOBAL/JMP_BBOOL, `@PG.4` ADDOFF dst):
all are genuine DLL rejections, not artefacts. The older corpus capture (`gen_ops_corpus.capture`) only reads the first chunk; `gen_cstrs.py`
follows the 0xff links (`dllc.walk_stream`), and no existing corpus record was found truncated.

**ADDOFF_GRANT** (template 1157) now executes (`src/vm.zig addoffGrant`), checked blob-exact on all three backends against the DLL
(`tests/data/ptr_corpus.jsonl`: 10 programs x 40 vectors, incl. read-only sources). `@PL` / `@PB` / `@PC` operands compile and run; an un-granted
`[@PC.n + x]` encodes the same slot word as `[@PL.n + x]` (DLL fact, replicated). **NADDR_INDEX_GRANT is silently dropped by the DLL in every form** and is
rejected by our compile.

**CALL_INDEX / CALL_EXECUTE / CALL_FRAME_CLEAR** compile (rules and state machine in `src/compile.zig`, hashes via `Compile.callees`;
`tests/data/calls_corpus.jsonl`, 32 programs incl. the real lab bins: 0 stream/blob mismatches, 12/12 rejections agree). `@SC` slots and `@PC`
are only valid inside CI..CFC. CALL_INDEX{COND} (class 7) is not supported. **Run time is a MODEL** (`src/calls.zig`, `CallTable`): the oracle has no
CPU block table (CALL_INDEX resolves the callee through executive objects), so the five scenarios in `tests/data/calls_run.jsonl` use expected
values from an independent Python model, not from the DLL.

**Verdict table.** `src/gen/verdicts.txt` stays a recorded table (it is keyed by operand shapes). Hold-out corpus (14667 programs the table was not
fitted to, `tools/gen_holdout.py`): memory/`%L`-bit forms agree except 6 IEC counter/timer ops; the large disagreement was immediates as read
operands. Immediate acceptance turned out to depend only on (operator, operand position), not on types: `src/gen/constpos.txt` (58 rows,
`tools/gen_constpos.py`) now rejects those positions. Hold-out result: DLL-rejected disagreements 2397 -> 919, wrongly rejected still 51
(CD_IEC/CU_IEC/CV/PV/R_IEC/S_IEC with `%M` operands and MOVE_SIGNATURE constants). Reported, not asserted.

**Const strings.** The standalone DLL cannot resolve operand area 8 (its resolver walks the CPU call-frame stack for a block object; it returns
0x9f000000 and the block aborts). `tools/gen_cstrs.py` hooks the two area-8 cases (`sub_10291930` address, `sub_10292240` size) in unicorn and
presents the program's constant pool; everything else (string handlers, record interpreter) runs unmodified. ASSUMPTION: the assembler's pool
stores a literal as `[n][chars][0]`, the handlers read S7 strings `[max][cur][chars]`; the harness and `mem.normalizeConstStrings` convert in place
(same size, offsets preserved). Corpus `tests/data/cstrs_corpus.jsonl` (b13_string.st, literal copy, six compare ops with literals, two IFs):
800/800 vectors exact on threaded/predecoded/x64 (asserted). Finding fixed on the way: a string operand with `len > max` aborts the block on the DLL
(error state 4) instead of just yielding RLO=0; only visible with a following statement. Open: any IF..ELSE / ELSIF built by the ST compiler makes
the DLL's compile stop silently after the first statement (int or string, cause not established); `c_if_else` records it (our compile accepts it).

## Status after the IF/ELSE / wrongly-rejected / GPS sweep

* Hold-out corpus: wrongly rejected 51 -> 0; DLL-rejected disagreements 919 -> 8 (`src/gen/never.txt` = ops the DLL rejects for every operand shape; imm operands use dt 0 in the verdict key; IEC structs in `%M` memory are now encoded).
* **IF/ELSE root cause (verified on the DLL emulation):** the ST front end emitted negated conditional jumps (`JMP{NEGATED}`) for ELSE/ELSIF/WHILE/FOR; the DLL silently stops compiling at them (no end record). Fix lives in the Zymatik repo (`zymatik/st/ax_lowering.py`): `JMP{NEGATED} L` -> `JMP{COND} T; JMP L; LABEL T` (AX form). Two more DLL quirks found: `JMP{COND}` to label id 2 encodes as `6d 02`, which the DLL decodes as SET_RLO (T ids now start at 3); and the DLL always reads L+1 payload bytes after `0x30`, so 0.0 must be `30 00` (the old bare `30` made every `x < 0.0` compare drop). Encoder/disassembler fixed in Zymatik; this decoder accepts both (legacy fallback).
* Raw legacy negated JMP still compiles to a dropped stream here (matches the DLL).
* GPS: whole ST_GPS_UTM program (real IF/ELSE jumps, no harness branching) re-run on the DLL: 17/17 points bit-identical between the Python VM, the DLL and all three Zig backends (southern hemisphere N0=10000 now correct). The old segmented `gps_corpus` still passes.
* Evidence tiers: x86 reference = unicorn emulation of the DLL, not silicon. Label-id order for ELSE/loops is by order of appearance (assumption). `tools/x86_oracle/utm_diff.py` (segment-following harness) is superseded by `tools/gen_gps_whole.py`/`check_gps_vm.py`.

## Status after the "run all bins on the JIT" sweep

Reference bins (`bins2`, 38 TIA-compiled blocks): **37 of 38 now load and run on all three backends, bit-identical** (4 random seeds x 3 backends, 1024 bytes of %L and the @PB.4 window compared). Was 23.
* Bool slot operands (`@SL/@SB/@SG/@SC .SlotBit.n`): descriptor 0, payload = area byte (0xA0 / 0xB0 / 0x92 / 0x94) << 24 | bit number (verified against the DLL's compile). Storage: SB bits at ctx 0x84e (verified by diffing the emulated context); SL (0x70) and SC (0x226e) bit positions are by analogy (8 bytes below the first scalar slot) -- assumption.
* NADDR_DIRECT_GRANT (template 37, private blob): compile matches the DLL word for word on 32 programs (`tests/data/naddr_corpus.jsonl`); run = bind the pointer slot to a window of the local frame. Run-time semantics not verified on the DLL.
* STRING operands behind pointer slots (`STR_COPY :String [@PB.4+x] ...`): descriptor 0x79 (+ pad word) like the DLL.
* The six "status 16" bins (B04, B09, B10, B14P, Compose, OuterFB) are DLL-compilable once a callee table is linked (`tools/gen_calls_corpus.py` uses one); status 16 was the missing table, not an unsupported operand. They already match in `calls_corpus`.
* **VM extensions (the DLL has no template: it rejects these blocks):** BBOOL family (LD/LDN/A/AN/O/ON/X/XN/ST/STN/SET/CLR/S/R_BBOOL), MOVE_BOOL_18/81, JMP_BBOOL. Semantics from the Python VM (a BBool is a byte, nonzero = true, written as 0/1), executed with the plain Bool templates. `compile.strict_dll = true` turns them off. Vectors in `tests/data/ext_vec.jsonl` come from an independent model, not from the DLL.
* Still not loaded: `defaultEntryFunction` (OB123): NADDR_INDEX_GRANT, which the DLL silently drops; needs host-side instance data.
* JIT: JMP_OUT is compiled natively (jump table); step budget and RLO ops are inlined. Handlers are still called through the shared table, so the JIT is about as fast as `predecoded` (~8 ns/step on the B06 loop vs ~17 for `threaded`, measured with `mc7run --repeat`). Real speed needs inlined operand access and type-specialised arithmetic: not done.

## Status after the hold-out / OB123 sweep

* Hold-out corpus: DLL-rejected disagreements 8 -> **0 of 11452**. All eight were the same rule: a Bool-typed statement with an immediate is refused by the DLL for ADDOFF, ADDOFF_GRANT (7/1), LD/A/O_CMP, MOVE (5/1), ST_BLOCK, STN_BLOCK (5/2).
* `JMP{NEGATED}` without `{COND}` (legacy SCL IF/ELSE form) is a DLL silent drop (99); now rejected as the DLL does (cstrs `c_if_else` agrees).
* NADDR_INDEX_GRANT: the DLL does not drop it silently -- compiling the real OB123 bytes returns status 0x60/0 (template 1123 not wired up in the vPLC 1200 build). Strict mode rejects it that way. Otherwise it is a VM EXTENSION: `NADDR_INDEX_GRANT size idx hash @PC.n type off` binds the call-frame pointer slot to `[off, off+size)` of z7 DB `idx`. The meaning is inferred from how OB123 uses it (idx 14..27, one callee call each), not from any DLL behaviour. `tests/ext_test.zig` runs OB123 with a host callee on all backends (14 calls, 14 windows).
* **All 38 reference bins load now** (OB123 included). `tests/compile_test.zig` runs with `compile.strict_dll = true`, so the DLL-agreement numbers contain no extension ops; the only remaining DLL-rejected disagreement is B04, which the DLL rejects (16) only because that harness compiled it without a callee table.

## Research: how a PLC stores and runs a downloaded program
See `docs/PLC_STORAGE_AND_DOWNLOAD.md` (object tree, attribute-to-compile-slot map, classic/retain/volatile blobs, OffsetInfo, download/activate, vPLC design) and `tools/inspect_loadable.py` (decodes `loadable.dat`).
See also `docs/PLCSIM_STORE_FORMAT.md` and `tools/omsstore.py` (decoder for a PLCSIM `fatInt` persisted store: OMSSTORE object files + `retain.o`).

## vPLC CPU: download -> flash -> compile -> cycle -> z7 (docs/VPLC_RUNTIME.md)
`src/oms.zig` (OMS object/value codec, the PLCSIM store / zOMSp encoding), `src/store.zig` (load memory in the PLCSIM `OMSSTORE` layout +
`RData/retain.o`), `src/cpu.zig` (block table by kind/number, activation FC -> FB -> OB, calls and instance DBs through CalleeList, process
image, standard / optimized DBs on z7, warm / cold restart), `src/cpu_main.zig` (`mc7cpu`), C ABI `mc7cpu_*` in `src/capi.zig`,
`tools/app2oms.py` (.app -> download payload), `examples/zomsp_cpu_host.py` (zOMSp-style host over the C ABI), `tests/cpu_test.zig`.
```
python3 tools/app2oms.py APP_DIR lab.oms
mc7cpu --flash vplc_flash --download lab.oms --shm s7_plc_shm --max-dbs 32 --seconds 10 --cycle-us 1000
mc7cpu --flash vplc_flash --shm s7_plc_shm --max-dbs 32 --seconds 10          # power on again: boot from flash, warm restart
mc7cpu --flash vplc_flash --shm s7_plc_shm --max-dbs 64 --ctl ctl.shm          # driven by zOMSp through include/mc7ctl.h until SHUTDOWN
python3 examples/zomsp_ctl_e2e.py                                               # zOMSp upload -> control block -> mc7cpu -> z7 (S7comm)
```
zOMSp side: `bridge/vplc_bridge.c` (C ABI, `vplc_bridge_attach(zomsp_ctx, rid, aid, length)`); direct-call alternative: `mc7cpu_*`.

## zymatik bundled (third_party/zymatik)
The tools and examples use `third_party/zymatik` (the zymatik these results were made with) unless `ZYM_ROOT` points elsewhere.
An older zymatik rejects the station's FB4 (`download: result 1 (rejected blocks)`, 470 / 482 mismatches); with the bundled one
`python3 examples/station_test.py` gives 482 scans, 0 mismatches, and rebuilds `tests/data/station.oms` byte for byte.

## Encrypted downloads (class-0x712 envelopes)

Code uploaded by sld/PLCSIM arrives as class-0x712 EncryptionData envelopes: per-byte XOR
with a session mask schedule anchored in the envelope's s0 (docs/PLCSIM_STORE_FORMAT.md §6).
`src/cpu.zig decryptEnvelope` decrypts them at install time from schedule records in the
`ZOMSP_KEY_STORE` JSON (`"masks"` object; set `Cpu.mask_store` to skip the env var). Blocks
without a record are rejected, exactly like an unknown key on a real PLC - there is no
cleartext fallback. Tools: `tools/mask_wrap.py` (encrypt a plaintext store + emit records),
`tools/mask_store_build.py` (records from a wire + encoder-boundary capture). Tests:
`tests/cpu_test.zig` ("mask scheduler" / "encrypted station download" / "encrypted lab
download") prove decrypted code runs byte-identically to plaintext across all backends.
