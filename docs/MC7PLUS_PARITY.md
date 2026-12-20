# MC7+ parity: TIA V16 compiler vs zymatik, mc7cpu vs the vPLC 1200 DLL (2026-12-20)

Evidence tiers: [D] read in Siemens code (V16 `Siemens.Simatic.Lang.Block.Compiler` / `FLDiagram` sources, vPLC DLL tables),
[T] tested or counted here, [I] inferred.

How it was measured:
* **TIA operators**: every `PlusOperator.X` the V16 sources reference (block compiler, LAD/FBD PlusGenerator, expanders): 457.
* **DLL operators**: the vPLC 1200 DLL's template table (`src/gen/tmpl.zig`): 333 operators with 1 411 template ids.
* **mc7cpu coverage**: `src/coverage_report.zig` asks the VM's dispatch (`vm.handlerFor`) for every template id
  (`zig run -O ReleaseSafe src/coverage_report.zig`).
* **zymatik**: every `OP.X` its ST / LAD front ends and the expander emit: 136.
* **Instruction classes**: the V16 compiler's `Compiler/Instructions/*.cs` (285 classes), compared by name with zymatik's
  ST / LAD sources. This is a rough match; some classes are base classes.

## 1. How TIA V16 compiles (what our compiler must reproduce) [D]
* Each instruction class (`Compiler/Instructions/X.cs`) writes PlusStatements in `GenerateMC7p`. The expander
  (`CodeGenPlus/DOL/Expand/PlusExpand.cs`) then lowers them to native addressing: NADDR_* / MOVE_NADDR_* / OFFSET_FOR_INDEX_*,
  grants, bounds and struct moves.
* **Calls**: `CALL :<Block_FC|Block_FB|Block_SFC|Block_SFB> <UDInt callee-list index> <UInt block number | indirect ident>`.
  Multi-instance FB / SFB calls use the same form. Methods use `CALL_METHOD <signature index> <class block> <callee index>
  <ident>`. Parameters travel in the call frame, not in the CALL operands. This is why the DLL's CALL row has 4 selectors
  (block kinds, codes 31..34) and a Word second operand.
* **IEC timers** (`IECTimer.cs`): `LD_BOOL IN` / `TON|TOF|TP :Time <instance> <PT>` / `ET :Time <dst> <instance>` /
  `LD_Q :Time <instance>` + `ST Q`. Counters (`Ctu/Ctd/Ctud.cs`) work the same way with CU_IEC / CD_IEC / R_IEC / CV / PV,
  which mc7cpu implements fully (6/6 each).
* Classic S5 timers and counters (`S_Pulse`, `S_Odt`, `S_Cu`, ...) use classic operators (LD_TIMER, SE/SD/SP/SS/SF, CU/CD,
  `*_COUNTER`) that are not in the DLL's table: the S7-1200/1500 code path has no classic timers.

## 2. mc7cpu vs the vPLC 1200 DLL [T]
| | count |
|---|---|
| DLL operators / template ids | 333 / 1 411 |
| template ids mc7cpu implements | **1 248 (88.4 %)** (1 041 -> 1 071 -> 1 093 -> 1 230 -> 1 248) |
| operators fully implemented | 200 (several operators share one template, e.g. the 4 CMP_STRUCT ops) |
| operators partly implemented | 9 |
| operators with no implemented template | 111 (6 more are handled by the record walker: JMP, JMP_IN / JMP_OUT, RET, RET_RLO, ADDOFF) |
| operators the DLL itself has no template for (special classes) | 13; the IEC timers among them now run natively |

Partly implemented:
* Comparisons: `A_CMP / O_CMP / X_CMP / LD_CMP` 70/90 and `JMP_CMP` 78/98 (the struct / string / DTL compare variants are missing).
* Moves and fills (`MOVE*`, `FILL*`): 5/7 each; 2 of the 7 type selectors are not implemented.
* `STR_COPY`: 1/4 (WString variants).
* Strings: STR_LEN / CONCAT / LEFT / RIGHT / MID / FIND / INSERT / DELETE / REPLACE now run for **String** (9 of the 13 STR_*
  operators, the String half of their templates). **[T]** `tools/diff_str_fn.py` runs each form on the real DLL under unicorn and on
  mc7vm with random %L strings (invalid headers, out-of-range and negative L / P, aliasing): **10 forms x 300 cases, 0 mismatches**.
  Operand order is the DLL's, `dest, IN, P, L` for MID / DELETE and `dest, IN1, IN2, P, L` for REPLACE [D: V16 `Mid.cs`,
  `Delete.cs`, `Replace.cs`]; zymatik had L and P swapped and now emits the TIA order. Not done: WString variants, STR_CHAR
  (TIA's FIND with a 1-char constant), STR_GET / STR_SET.
* Status bits: `{LD,A,O,X}{N}_OK` on Real / LReal (16 templates). **[T]** `tools/diff_ok.py`: 16/16 forms match the DLL, including
  its rule that denormals are *not* OK. `{LDN,A,AN,O,ON,X,XN}_Q` (IEC timer Q in logic chains) run on mc7cpu's timer instance [I:
  the DLL's probes refuse every *_Q shape without the Time type, like LD_Q].

* **Struct operations** (templates 740 MOVE_STRUCT / MOVE_STRUCT_INDEX / _AT, 741 {LD,A,O,X}_CMP_STRUCT, 744 RESET_STRUCT).
  The first operand is a type id, not a size [D: V16 `ExpandBase.CreateMOVE_STRUCT(mapId, ..)`]. The DLL normalises it
  (sub_10274000) and treats 0x0200_00tt as an elementary type; UDT ids need the CPU's type objects. **[T]** `tools/diff_struct.py`:
  MOVE and the 8 compare forms (4 ops x EQ / NE) over 72 elementary ids and 3 UDT-range ids, 2 700 cases, **0 mismatches**.
  What was measured: bytes moved per elementary id (table in vm.zig), the 4th blob operand of CMP_STRUCT (logic op * 2 + NE; mc7cpu's
  compiler now emits it like the DLL), String / WString ids (MOVE only zeroes the length; CMP gives RLO 0), ids normalising to an
  elementary id compare "not equal", other unknown ids give RLO 0. Not done: UDT layouts (the host hook `CallHost.type_size` is there,
  the CPU does not fill it yet, so UDT ids are a no-op like the standalone DLL), the INDEX / DYNAMIC / AT variants (742, 743, 745,
  1125) and RESET start values. zymatik does not need MOVE_STRUCT: its whole-struct assignment is a byte MOVE_BLOCK, which copied
  **one byte** until now (count 1); it now copies the struct's size (optimized size in FBs).
* **Native addresses, base set** (templates 38 NADDR, 39 NADDR_GRANT, 44 NADDR_NIL(_IF), 46 NADDR_OFFSET, 48 NADDR_DB,
  49 NADDR_GRANT_LEN, 53 MOVE_NADDR, 54 MOVE_NADDR_GRANT, 64 IS_NIL, 65 IS_GRANTED, 1036 MOVE_NADDR_3). Pointer slots now carry the
  native address (area, DB number, bit offset) besides the granted window, like the DLL's 52-byte slot (+0 flags 0x40 granted,
  +2 area, +4 DB, +8 size, +12 bit offset, +16 base). Areas: I 0x81, Q 0x82, M 0x83, L 0x86, DB 0x84 (DB n of the CPU / z7).
  **[T]** `tools/diff_naddr.py`: 15 programs (grant in / out of range, grant-len, copies, nil / granted tests, field extraction,
  offset change on a granted pointer: the DLL clears the grant flag but keeps access) run on the DLL and mc7vm, **0 mismatches**.
  The recorded compile verdicts that refused these shapes came from probes without pointer slots in the block header; mc7cpu now
  skips them for this set (this raises the corpus "disagree" count by 42, all NADDR shapes).
  Not done: NADDR_AREA (the DLL ignored a change from DB to L; not understood), NADDR_INDEX / _INSTANCE* / _AREF / 32 / 48 / ANY /
  NENA / FROM_TSL, MOVE_NADDR_4..6 / _TO_TSL, KEEP_GRANTED, the AREF / MREF / BOUNDS family and the Variant ops on top.

### Round 2026-12-20 (b): UDTs, Windows, coverage 1 093 -> 1 230
* **UDT / struct type layouts** from the CPU's type objects (`Cpu.typeInfo`, the PLCSIM member tables): optimized size, classic
  size and the leaf members. [P] "User_data_type_1" = 12 / 10 bytes, exactly the sizes PLCSIM stores in its Array-of-UDT entries.
  MOVE_STRUCT / *_CMP_STRUCT / RESET_STRUCT now work on UDT ids (0x91.. UDT, 0x92.. struct): copy over the type size, compare
  member by member (padding and unused Bool bits do not count). An id the DLL "maps" (0x99.. -> 0x91.., 0x0201.. -> 0x0200..) uses
  the classic layout [I: the mapped copy sub_10272440 is not decoded].
* **Pointers into DB structs**: NADDR with area 0x84 resolves DB n through the CPU (`CallHost.db_window`): an optimized DB gives its
  work memory, a standard DB its classic bytes. [T] `tests/cpu_test.zig`: NADDR_GRANT into PLCSIM Project4 DB3 (Static_2[1,1] ->
  Static_1[0]), MOVE_STRUCT DW#16#91000001 and LD_CMP_STRUCT through the pointers; the z7 view shows the copied UDT; threaded, x64
  and x64 Win64 backends.
* **DLL-exact blobs** for the struct ops and the NADDR base set: `tests/data/struct_corpus.jsonl` (213 programs compiled by the DLL,
  `tools/gen_struct_corpus.py`) -> 0 stream / 0 blob mismatches. Found on the way: MOVE_STRUCT / RESET_STRUCT mark their struct
  operands with descriptor bit 0 and MOVE_STRUCT carries a 4th operand (0xff); NADDR_GRANT / NADDR_GRANT_LEN / MOVE_NADDR_GRANT keep
  the length as a leading blob word in front of the statement address (mode-3 static operand), with {WRITE} = 0x40000000.
* **Raw compares** (100 templates): {LD,A,O,X}_CMP and JMP_CMP on Offset (selector 18, decoded type 38/80), ARef (19), Pointer (20),
  Any (21, EQ / NE). [T] `tools/diff_cmpraw.py`: 6 400 cases, 0 mismatches. Offset orders as signed 24 bit; ARef bytes 1-3 and
  Pointer bytes 3-5 are ordered, the leading bytes must be equal for any order relation.
* **WString** for the 9 STR_* functions. [T] `W=2 tools/diff_str_fn.py`: 10 forms x 300 cases, 0 mismatches (zymatik's IR gained
  `OperandType.WString = 62`). Not modelled: on the DLL, WString REPLACE also writes chars past the destination's max, and
  overlapping string operands give an empty result.
* **NORMALIZE / SCALE / POW_I** (28 templates). [T] `tools/diff_math.py` (one op per run): NORMALIZE 0 mismatches; SCALE 12 of
  3 200 (f32 rounding of huge DInt / LInt operands); POW_I 10 of 1 920 (the DLL's CRT pow is not correctly rounded in a few cases,
  ours is). The fitted rules (raw VALUE bits on MAX <= MIN / non-finite / out of range, 2^69 / 2^70 / 2^37 overflow windows, the
  Real exponent of POW_I going through Real) are in the vm.zig comments.
* **Windows**: `zig build -Dtarget=x86_64-windows` builds mc7run / mc7cpu / mc7plc / mc7vm.dll (`src/os.zig`: clocks, sleep,
  shared file mapping, VirtualAlloc'd JIT memory). The x64 JIT emits the Microsoft x64 convention there (rcx / rdx, 32-byte shadow
  space); backend kind `x64_win64` builds and runs that code path on Linux (Win64 trampolines), and the call / CPU / UDT tests run on
  it. Not run on a Windows machine yet.

### Round 2026-12-20 (d): zymatik gaps, bit operands behind pointers
Gap survey (`tools/gap_survey.py`, `docs/GAP_SURVEY.txt`): **57 of 86 blocks run** (was 48), **no zymatik compile errors left**
(was 27). The rest: 14 need their TIA project (global DBs, DATA_BLOCK / OB files; `zymatik.project.TiaProject` compiles them for
the Python VM, there is no project -> mc7vm wire path yet), 7 are test fragments without an interface, 7 call other blocks (run them
linked), 1 refused (string conversions: the DLL has no CONVERT for String; TIA calls system functions for them).
Runtime checks: `tools/zym_semantics.py`, 7 programs x 2 backends, all right.

zymatik fixes (copies in `patches/zymatik/`, diff `patches/zymatik-gaps-round.patch`); the zymatik test scripts pass / fail exactly
as before:
* **IEC counters in an FB were 2 bytes** and overlapped the next members; now 3 x the value width (flags byte, PV, CV as vm.zig
  keeps them), with `c.Q / QU / QD / CV / PV / CU / ...` readable. **R_TRIG / F_TRIG instances were 2 bytes too** (their inlined body
  writes bytes 4..6). New library FBs **RS / SR** (inlined like R_TRIG). `inst(...)` of a local library / user FB instance now
  lowers to the FB call (it stayed a bare CALL), and `inst.member` of a nested FB instance resolves.
* **Literal moves were typed by the literal**: `w := 16#1238` on a WORD was `MOVE :DWord` and overwrote the next 2 bytes (the DLL
  writes 4 bytes too, [T]); now typed by the destination.
* **Integer results are converted to the destination width**: `b[i] := i * 100` into DINT elements, `FOR i := -2` (NEG :DInt into
  an Int), Int temps stored into DInt members.
* **FOR bounds / step temps** take the loop variable's width (an Int bound in a 32-bit slot never ended b06_array2d's loop).
* **Arrays**: `ARRAY[-2..2]` declarations were cut to `ARRAY[`; arrays of UDTs were laid out as 2 bytes; local `arr[i].x` was
  parsed as `arr.x[i]`; `arr[i] := a` copied 2 bytes; `arr[i].y` read the `.x` offset; 2-D arrays always hit element [0, 0];
  1-D arrays not starting at 0 were indexed from 0. All fixed (OFFSET_FOR_INDEX_INIT_2 gets the declared bounds).
* **Slices on locals**: `w.%X3`, `w.%B1`, `d.%W1`, also as targets (`w.%X0 := TRUE` stores the bit, not a BBOOL byte).
* **NORM_X / SCALE_X** with the DLL's operand order and type selectors; **CASE** compares as DInt; **Time compares** as DInt;
  **CONVERT** from / to BYTE / WORD / DWORD uses USInt / UInt / UDInt (the DLL has no bit-string CONVERT; same-width becomes MOVE).

mc7vm fixes, [T] against the DLL (`tools/diff_naddr.py`, 30 programs, 0 mismatches):
* bit operands behind a pointer (`LD_BOOL / A_BOOL / O_BOOL / XN_BOOL / ST [@PL.0 + bit]`) compile and run; mc7vm refused them;
* a pointer set by NADDR without a grant reads and writes its address like the DLL (it read nothing).

Porting estimate for the families asked about (DLL probes in a plain FC):
* **F_* (fail-safe, 29 templates)**: the DLL refuses every F op tried in a normal block (status 5 / 6 / 7): they need an F-block
  header and the F runtime context. Large effort; no zymatik emitter.
* **Variant (CHECK_TYPE*, SET_TYPE*, MOVE_TYPE*, GET_TYPE_INDEX, bounds ops, ~20)**: SET_TYPE / CHECK_TYPE / MOVE_BOUND compile in
  an FC; CHECK_TYPE gives RLO 1 when the pointer's type differs from the id (observed for elementary ids), 0 for equal and for the
  UDT id tried. MOVE_TYPE / GET_TYPE_INDEX are refused without more header context. Medium effort, mostly type-id decoding; no
  zymatik emitter yet, so no program runs better until zymatik emits VARIANT code.
* **NADDR rest (INDEX / INSTANCE* / AREF / 32 / 48 / FROM_TSL ...)**: need callee and instance tables (call context); medium.

### Round 2026-12-20 (c): addressing set 2, STR_GET / SET / CHAR, UDT reset, gap survey
* **NADDR family, set 2** [T `tools/diff_naddr.py`, 25 programs, 0 mismatches]: NADDR_DIRECT (address of an operand, not granted),
  NADDR_AREA (sets the area, DB number := 0), MOVE_OFFSET / MOVE_AREA / MOVE_DBNO / MOVE_DBLEN, MOVE_NADDR_4 / 5 / 6, IS_DB_READONLY,
  IS_CLASSIC, KEEP_GRANTED (no visible effect).
* **STR_GET / STR_SET / STR_CHAR**, String and WString [T `tools/diff_strchar.py`, 900 cases, 0 mismatches]: 1-based index; SET at
  len + 1 appends (within max); CHAR returns the first position or 0.
* **RESET_STRUCT of a UDT** now restores start values: when the struct lies in a DB, the DB's initial value (ValueInitial) at the same
  place [I: the type's own start values are what TIA built the DB from]; elsewhere 0. [T] cpu_test: Static_1[0] back to int 69.
* **Not done, on purpose**: MUX / MUX_2 / XCHG / FIND. The V16 compiler lowers MUX to compares (Mux.cs) and has no emitter for XCHG
  or FIND; the DLL refused every operand shape tried for them, so their forms are unknown.
* **AX libraries**: the SIMATIC AX system libraries are encrypted compiled bodies, and the bundled stc is a license-bypassed build;
  neither is used. `examples/gap_survey/ax_style.st` re-states their functions in ST (math, conversion, counters, timers, edge
  detection, bit access, bistable) next to strings, structs, arrays, CASE, system calls and calls.
* **Gap survey** (`tools/gap_survey.py`, output in `docs/GAP_SURVEY.txt` / `docs/gap_survey.json`): 86 blocks from our ST test
  programs, zymatik's ST / SCL corpora and examples, and the LAD / FBD (SimaticML) test files. **48 run, 7 run only linked** (they call
  other blocks: CALL needs the callee, use st2oms + mc7cpu), 1 fault on a zero frame (b06, step limit), **3 refused by the VM and the
  DLL alike** (zymatik emits forms the DLL has no template for: CONVERT between bit strings and integers, CONVERT to / from String
  into a 4-byte slot, LD_CMP :Time), **27 stop in zymatik** (DATA_BLOCK sources, member access of IEC counter / edge / bistable
  instances and of arrays of structs, bit access `w.%X3`, global DB symbols in LAD, NORM_X / SCALE_X typing). Fixed on the way:
  CASE compared on DWord (`LD_CMP =GE :DWord`, refused by the DLL) -> DInt.
* **Templates left to port**: 163 in 105 operators: FIND 8, XCHG 6, MOVE_STACK 6, MUX / MUX_2 8, MOVE_MEM 4, LOOP_NE / LOOP_GT 8,
  STR_COPY String <-> WString 3, INC_REF 3, the 2 unsupported selectors of MOVE* / FILL* (14), the INDEX / DYNAMIC / AT struct
  variants (11), the remaining NADDR (NADDR_INDEX / AREF / 32 / 48 / NENA / GRANT_IF / INSTANCE* / FROM_TSL / GRANT_BLOCK*, MOVE_MREF /
  MOVE_AREF / MOVE_GRANT_LEN / MOVE_NADDR_TO_TSL, REGRANT_INSTANCE, MREF, ADDOFF_TYPED), Variant (CHECK_TYPE*, SET_TYPE*, MOVE_TYPE*,
  GET_TYPE_INDEX, SET_BOUNDS / SET_TYPE_BOUNDS*, MOVE_BOUND(S), REMAINING_ELEMENTS*, CHECK / MOVE_SIGNATURE), errors (THROW*,
  GET_ERROR, INTERLOCK, SUPERVISION), GATHER / SCATTER, CONVERT_TIME, RUNTIME, PERFORMANCE_COUNTER / _FREQUENCY, PT, JL, and the
  F_* fail-safe family (29). (JMP / JMP_IN / JMP_OUT / RET / RET_RLO / ADDOFF are run by the record walker, not by template.)

Missing, by family (153 operators the VM never mentions):
| family | operators | effect on real programs |
|---|---|---|
| **pointer / addressing (expander output)** | NADDR, NADDR32/48, NADDR_AREA/AREF/DB/DIRECT/INSTANCE*/INDEX/OFFSET/GRANT*/NIL*/NENA/FROM_TSL, MOVE_NADDR*, MOVE_AREF/MREF/MEM/AREA/OFFSET/INDEX/BOUND(S)/DBNO/DBLEN/GRANT_LEN/STACK, MREF, ADDOFF_TYPED, REGRANT_INSTANCE, KEEP_GRANTED, IS_GRANTED, INC_REF | the largest gap. TIA uses these for VARIANT / DB_ANY / REF_TO parameters, indirect DB access (`WORD_TO_BLOCK_DB`, PEEK/POKE), arrays of UDTs passed InOut, and instances handed down as parameters. Direct, statically addressed code (what zymatik emits) avoids them |
| **struct operations** | MOVE_STRUCT*, RESET_STRUCT*, `*_CMP_STRUCT*` | assigning or comparing whole UDT / struct variables, `#a := #b` for structs |
| **strings (rest)** | STR_CHAR, STR_GET, STR_SET, every WString variant | WSTRING functions, FIND with a single-character constant, string <-> char-array moves |
| **type / Variant** | CHECK_TYPE*, SET_TYPE*, GET_TYPE_INDEX, MOVE_TYPE / MOVE_TYPE_INFO, IS_NIL, IS_CLASSIC, IS_DB_READONLY, CHECK_SIGNATURE, MOVE_SIGNATURE, SET_BOUNDS | VARIANT parameters, TypeOf, IS_ARRAY, MOVE_BLK_VARIANT, Serialize / Deserialize |
| **math / misc** | POW_I, NORMALIZE, SCALE, MUX / MUX_2, XCHG, FIND, GATHER / SCATTER, CONVERT_TIME, RUNTIME, PERFORMANCE_COUNTER / _FREQUENCY | `**` on integers, NORM_X / SCALE_X, MUX, SWAP, GATHER / SCATTER, time conversions (`T_CONV`), RUNTIME |
| **loops / jumps** | LOOP_GT, LOOP_NE, JL | the FOR forms TIA emits when bounds are not constant, CASE jump lists (zymatik lowers CASE to compares) |
| **errors** | THROW, THROW_IF, THROW_OP_IF, GET_ERROR, INTERLOCK, SUPERVISION | GET_ERROR / local error handling, array bound / access errors raised as program errors |
| **fail-safe** | F_ADD/F_SUB/F_AND/F_OR/F_XOR/F_NEGATION, F_CC_*, F_ENCODE, F_GATHER/F_SCATTER, F_PROPAGATE | F-blocks (Safety). These need the F runtime and CRC / signature checks |

Also missing outside the template table:
* **System calls (now wired)**: TIA's `CALL :Block_SFC|Block_SFB <UDInt callee index> <UInt number>` [D: PlusExpand.cs
  ExpandCallBegin] runs on templates 104 (SFC) / 105 (SFB). Parameters travel in the @SC call frame with the FC slot ABI (Ret_Val
  first, then Input / Output in declaration order; InOut and struct outputs as @PC pointers from 2; an SFB instance as @PC.4).
  Built into the VM: TIME_TCK (SFC 64), RD_SYS_T (SFC 1, DTL of the UTC system time). Built into mc7cpu: Program_Alarm (SFB 108):
  SIG edges go to an event ring in the control block (`include/mc7ctl.h` MC7CTL_ALARM_RING); the vPLC host turns them into zOMSp
  alarm events (`examples/alarm_demo`: alarm 2 is now a Program_Alarm, 14/14 events consistent with the z7 table).
  Every other number goes to the host hook `mem.CallHost.sys`; unknown ones raise diag 0x253f like the DLL.
  Assumptions [I]: the DLL's acceptance of @SC operands around a TIA CALL without CALL_INDEX is not verified (the DLL compile
  needs a header callee list we do not build for system blocks); Program_Alarm carries SIG / Error / Status only (no SD_1..SD_10,
  TIMESTAMP, alarm text ids), and the alarm number is the instance's byte offset in the z7 image, mapped by st2oms.
  Still missing: WR_SYS_T, RD_LOC_T, GET_DIAG, DPRD_DAT / DPWR_DAT, RDREC / WRREC, TSEND / TRCV, CREATE_DB, READ_DBL. RDREC and
  TSEND need a host implementation behind `CallHost.sys` (I/O records, TCP); the hook is there, the handlers are not.

## 3. zymatik vs TIA V16 [D/T]
* zymatik emits 136 operators. The V16 compiler can emit 457, 333 of which the DLL knows. The 322 TIA operators that zymatik
  never emits are mostly the addressing / struct / Variant / string / F families above, plus the edge-detection forms (A_FP,
  A_FN, FP/FN and *_FP/FN chains), the *_BLOCK forms (ADD_BLOCK, AND_BLOCK, ST_BLOCK...), shifts (SLQ, SRQ, RLQ, RRQ), BIT /
  SET_BIT / LD_BIT, SWAP, the CRC operators and GET_ERRORID.
* Instruction classes (285 in V16): 122 are named in zymatik's ST / LAD front ends. Missing (non-safety):
  * string / conversion: Serialize / Deserialize, T_Conv, T_Comp, S_Conv, S_Comp, S_Move, RealConvert, Swap;
  * Variant / DB_ANY: Varef_To_Variant, Variant_To_Db_Any, DB_Any_To_Variant, Variant_Get_*, Is_Type, Is_Null, Is_Read_Only,
    Eq_Type / Ne_Type, Eq_ElemType / Ne_ElemType, Is_Elements_Type, Init_Variant, AssignmentAttempt;
  * CRC (Crc, Crc16, Crc24, Crc32), Gather_Blk / Scatter_Blk, GetBlockName, Get_Error / Get_Error_Id, Throw;
  * classic timers / counters: SimaticTimer, SimaticCounter, S_Pulse, S_Odt, S_Odts, S_Offdt, S_Pext, S_Cu, S_Cd, S_Cud,
    Preset_Timer, Reset_Timer;
  * GRAPH timers / counters (G7_*, S_G7_*);
  * STL jumps (JL, Jmp_In / Jmp_Out, Jmp_Negated, Ret_Negated), Rol_A1 / Ror_A1;
  * 68 F_* safety instructions.
* zymatik emits one operator TIA does not: FUNCTION_ENTRY (its own block prologue marker).

## 4. What to do for feature parity, by payoff
1. ~~System calls the TIA way~~ (done: TIME_TCK, RD_SYS_T, Program_Alarm; RDREC / TSEND need host handlers behind `CallHost.sys`).
2. ~~Strings~~ (String done and DLL-verified; WString, STR_CHAR / GET / SET left).
3. ~~Struct move / reset / compare~~ (base done, DLL-verified for elementary ids; UDT layouts need the CPU type registry).
4. ~~Status bits~~ (done; *_OK DLL-verified).
5. **Addressing family** (base set done, see above; the rest of NADDR*, MOVE_NADDR*, grants and bounds): needed to run TIA-compiled blocks that pass VARIANT, DB_ANY,
   REF_TO or InOut arrays of structs. This is the biggest piece of work.
6. Math / misc: POW_I, NORMALIZE, SCALE, MUX, XCHG, GATHER / SCATTER, CONVERT_TIME, loops LOOP_GT / LOOP_NE, JL.
7. Errors (THROW*, GET_ERROR), then the F family, which only makes sense with an F runtime.

zymatik side: strings, the edge-detection forms (R_TRIG / F_TRIG through A_FP / A_FN), shifts and rotates, CRC, and Variant
come first; they are the common SCL features that TIA compiles and the VM, once extended, would run.
