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
| template ids mc7cpu implements | **1 093 (77.5 %)** (1 041 before the system-call / string / status-bit round, 1 071 after it) |
| operators fully implemented | 183 (several operators share one template, e.g. the 4 CMP_STRUCT ops) |
| operators partly implemented | 23 |
| operators with no implemented template | 114 (6 more are handled by the record walker: JMP, JMP_IN / JMP_OUT, RET, RET_RLO, ADDOFF) |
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
