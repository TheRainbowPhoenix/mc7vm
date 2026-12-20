# vPLC runtime: download -> flash -> compile -> cycle -> z7, modelled on the vPLC 1200 DLL

Tiers: **[D]** read in the DLL decompilation (addresses = `Siemens_Simatic_PlcSim_Vplc1200_dll.c`), **[T]** checked by running the DLL
under emulation, **[P]** measured on real data (PLCSIM store, AX `.app`), **[F]** ARM firmware, **[I]** inferred / vPLC choice.
Code is treated as plaintext MC7+ (the `Code` attribute without the 0x712 envelope).

## 1. How the DLL does it

| step | DLL | evidence |
|---|---|---|
| download | objects arrive as an OMS object tree (CreateObject + attributes); the firmware builds a *passive tree* inside a transaction, then activates it | [F] "download: begin_transaction / add_object to passive tree" |
| register | `Block::virt_1D4` (activate) -> `sub_101EA2F0`: if RID & 0xC0000000 == 0x80000000, insert into the CPU block table `cpu[1031 + kind]` keyed by BlockNumber (+400); state +672 = 4. `virt_1D8` removes it, state 3 | [D] |
| block kinds | vtable +0x1F8: **OB 0, DB 1, FC 2, FB 3** | [D] `OB/DB/FC/FB__virt_1F8` |
| lookup | two-level directory `page[number >> 8][number & 0xff]` (`sub_101EA390`); the compiler first looks in a pending-download table, then the CPU table (`sub_10224C90` DB = kind 1, `sub_10224E30` FC/FB/OB) | [D] |
| compile ("activate") | `sub_101E8C20(kind)` for kind 2, 3, then 0: every block whose handle (+980) is 0 goes through `eei_compile_block`; handle stored at +980 | [D] |
| compile inputs | property slots of the block: +0x20 CalleeList (arg 7), +0x40 Code (args 1,2), +0x60 InterfaceSignature (arg 6), +0x80 LongConstants (args 3,4) | [D] |
| start an OB | `OB__virt_20C`: no handle -> error **8206** (+ block number); else runtime meter, PIP 1..4 input update, `FunctionalObject__virt_20C` -> interpreter `sub_107E59F0(handle)`, PIP output update | [D] |
| call levels | per-thread context; a nested call advances the context by **6688 (0x1A20) bytes**; local stack usage -= block local size | [D] `sub_10468420` |
| callee / caller slots | caller `@SC` at ctx+0x226E = **0x1A20 + 0x84E** = callee `@SB`; i.e. calls.zig's "callee @SB = caller @SC" is the DLL's memory layout | [D] arithmetic |
| DB data | DB object holds three 32-byte buffer descriptors at +0x308 / +0x328 / +0x348 (size +8, data +0xc): classic / retain / volatile | [D] `sub_104A9270` |
| identity hash | `sub_101F3110`: GF(2)-linear 64->32 bit hash; CALL_INDEX / NADDR_INDEX_GRANT operands = hash(reversed loadable identity) | [T] 3/3 operands of OB123 |

## 2. How the vPLC mirrors it (this repo)

```
zOMSp (server)                              mc7vm C ABI (src/capi.zig)               vPLC CPU (src/cpu.zig)
 zomsp_stream(complete) --object bytes-->  mc7cpu_install   --> Flash.commit (src/store.zig: OMSSTORE/<CLASS>/0/<RID>.new -> rename)
                                                           \--> Cpu.install: objects -> block table [kind][number] (replaces = new handle)
 zomsp_activation(cb)   ------------------> mc7cpu_activate --> compile FC, FB, OB without handle; lay out new DBs over z7
 cycle thread           ------------------> mc7cpu_scan     --> absorb z7 writes to optimized DBs; PII <- z7 I; OB1, OB>=123 (number order);
                                                                z7 Q <- PIQ; publish optimized DBs
 shutdown               ------------------> mc7cpu_close    --> RData/retain.o (power-off)
 boot                   ------------------> mc7cpu_open     --> Flash.load -> install -> activate -> startup (warm: retain.o, cold: start values)
```
`mc7cpu` (src/cpu_main.zig) is the same flow as a process: `mc7cpu --flash DIR [--download X.oms] --shm s7_plc_shm --seconds S`; with
`--ctl FILE` it is driven by the shared-memory control block of section 5 instead of direct calls.
`examples/zomsp_cpu_host.py` drives the C ABI the way a zOMSp host would (two download transactions, activation, cycles, power cycle).

### Data in z7
* **I / Q**: z7 areas are the peripheral image; the CPU copies I -> PII at cycle start and PIQ -> Q at cycle end (`pi_bytes`, default 1024 like an
  S7-1200). Outputs are owned by the program: a client writing z7 Q is overwritten (as on a PLC); M is shared live.
* **Standard DB**: the classic blob *is* z7 DB n (zero copy); absolute addresses work 1:1. `ClassicRetain` -> the whole DB is retentive.
* **Optimized DB**: retain / volatile blobs live in the CPU; members are projected to z7 DB n at their classic address (`t_com_offset` from the
  type description) after every cycle, and bytes a client changed since the last publish are taken back before the next cycle.
* **Instance DBs**: `NADDR_INDEX_GRANT size idx hash @PC.n` = CalleeList[idx] is a DB -> its window (standard: classic blob).
* **Retain**: `RData/retain.o` in the PLCSIM record format; record 2 = `[u32 BE DB RID][u32 LE len][blob]`... + 0xFF (erased).
  Warm restart restores retain members, everything else starts from ValueInitial; `--cold` ignores retain.o.

### Program-cycle OBs
OB1 and OB >= 123 in number order (S7-1200/1500 rule). Startup / interrupt OBs are not scheduled yet.

## 3. Verified
* lab `.app` (OB123 + 18 FC + 19 FB, 14 instance DBs built by `tools/app2oms.py`): all 38 blocks compile through the CPU table (0 rejected),
  34 calls per cycle, 0 faults, B05's counter in DB6 = number of cycles, z7 image byte-identical on threaded / predecoded / x64 (500 cycles).
* the PLCSIM DB3 objects (from the user's `fatInt`): every member at its TIA standard address in z7 DB3 (6 Reals, 2 Strings, Bool byte 538 = 0xC6);
  z7 writes in RUN; warm restart keeps `entry_optim1` (retain), resets `entry_db_1_real`; cold restart resets both.
* the user's FC1 logic as OB1 (DLL compile status 0): Q0.1 stays 0 because `AN Q4.0 -> R Q0.1` resets it every cycle (Q4.0 is never set by the
  program and client writes to Q are overwritten); an M4.0 variant gives Q0.2 = I0.1 AND M4.0 driven from z7.
* our flash is read by `tools/omsstore.py` / `tools/omsdbtype.py` exactly like a PLCSIM store (0 parse errors).
* `zig build test`: 40/40 (tests/cpu_test.zig: lab program on 3 backends, missing instance DBs, PLCSIM DB3, PLCSIM arrays/struct/UDT DB3, PLCSIM String/UDT/2-D arrays, Project4 2-D Bool / 2-D UDT,
  process image, ST 'station').
* ST project `examples/station.st` (FC Scale, FB Motor/Hysteresis/Blinker, PROGRAM Station with CASE, ARRAY ring buffer, %IW/%QW/%QB):
  482 scans against an independent Python model, 0 output mismatches and DB1 counters/ring buffer equal, all 3 backends, by direct C calls
  (`examples/station_test.py`) and through zOMSp + control block + z7 (`examples/zomsp_ctl_e2e.py`).

## 4. Inferred / open
* Settled since the first version (from the DLL [D]): CalleeList kind byte 1/0x11 OB, 2/0x12 FC, 3/0x13 FB, 6 DB (AX loadable 1 FC, 2 DB,
  4 FB -> 2, 6, 3); one pointer slot = one contiguous window; the vPLC lays out an optimized DB as [volatile | pad4 | retain] and keeps
  instance-DB retain ranges in attribute 0x7f00. The concrete optimized-DB layout of PLCSIM is still the user's data, not DLL code [I].
* NADDR_INDEX_GRANT itself is not implemented by the vPLC 1200 build (status 0x60); its meaning (CalleeList DB entry -> window) is from OB123 +
  loadable.dat [P], not from DLL code.
* Arrays / structs / UDTs in optimized DBs: decoded from the TestDebug_new_udt snapshot (docs/PLCSIM_STORE_FORMAT.md 5b) and flattened to
  leaf members (oms.MemberTable, cpu.parseMembers); every element is projected to z7 at its TIA standard address, client writes are taken
  back, warm restart keeps the retain copies (tests/cpu_test.zig); also Array of String, Array of UDT and multi-dim scalar arrays
  (docs/PLCSIM_STORE_FORMAT.md 5c). Project4 adds multi-dim Bool arrays and multi-dim arrays of UDT (5d). Still open: arrays in FB instance DBs.
* Object deletion, download-in-RUN consistency checks (the firmware's "persistent follows non-persistent"), PIP 1..4, startup OBs,
  timers/counters areas, OMSp symbolic access through the member table (z7 symbols.zig) - not done.
* retain.o: only record 2 is written; the other records (diag buffer, hashes) are left out; the u32 head is copied from PLCSIM.

## 5. zOMSp <-> mc7cpu <-> z7 over shared memory (control block)
Our own interface, not a DLL structure: the DLL is one process and calls its CPU directly; this splits server and CPU into processes.
```
 TIA / client --OMS+ TLS--> zOMSp server --stream object 2000/42 commit--> bridge/libvplc_bridge.so  (C, in the zOMSp process)
                                                                              | writes payload + cmd, bumps req_seq
                                                                              v
                                                             ctl.shm  (include/mc7ctl.h: 4096 B header + payload)
                                                                              ^ polled every cycle (every 250 us in STOP)
                                                                              |  executes, writes result, ack_seq = req_seq
                                                             mc7cpu --ctl ctl.shm --shm <z7 dir>/s7_plc_shm
                                                                              | scans read/write I Q M DB
 S7 clients <--S7comm--> z7 (maps ./s7_plc_shm) <=========== same file ==========+
```
* Header (native-endian, 352 B used): magic "MCTL", version 1, payload_capacity, **req_seq** (host) / **ack_seq** (cpu), cmd, result,
  payload_len, state (boot/stop/run/off), cycle_us, last_cycle_us, cycles, steps, blocks[OB,DB,FC,FB], rejected, faults, diag ring
  (64 x `code<<16 | kind<<14 | number`, diag_count = entries ever written). One request in flight; release/acquire on the seq words.
* Commands: 1 INSTALL (flash commit + install), 2 ACTIVATE, 3 DOWNLOAD (both; result = rejected blocks), 4 RUN, 5 STOP, 6 SAVE_RETAIN,
  7 WARM / 8 COLD restart, 9 SHUTDOWN (retain.o, exit), 10 CYCLE (test hook: one scan while in STOP).
* zOMSp stream objects have a fixed length, so an upload is framed: `"MC7VPLC1" | u32 LE len | u32 LE cmd | OMS payload | zero pad`.
* The bridge is plain C with no callbacks into the host: `vplc_bridge_open / _attach(zomsp_ctx, rid, aid, length) / _post(cmd, data, len,
  timeout)`. Any language can write the control block directly instead (examples/zomsp_ctl_e2e.py maps the same struct with ctypes).
* The direct-call alternative stays: `mc7cpu_open / _install / _activate / _scan / _diag / _close` (src/capi.zig, libmc7vm.so) for a host
  that runs the CPU in its own process.
* Build: `gcc -O2 -fPIC -shared -Iinclude -o bridge/libvplc_bridge.so bridge/vplc_bridge.c -L<z7>/zig-out/lib -lzomsp -lpthread`.
* Verified (`examples/zomsp_ctl_e2e.py`, all 3 backends): TLS upload -> DOWNLOAD acked in ~8 ms with 0 rejected, load memory written in the
  PLCSIM store layout, 482 CYCLE requests vs the station model 0 mismatches (~0.33 ms per request round trip), z7 S7comm reads of QB0/QB1
  and DB1 equal the shm, RUN ~110k cycles/s for station, an S7comm write to I0.0 starts pump 1 (Q0.0, QB1 = 1), warm restart, no
  diagnostics, SHUTDOWN exits 0.

## 6. Siemens OMSp client, TIA DB access path, PLCSIM store compatibility
See docs/OMSP_COMPATIBILITY.md: Siemens' Linux OMSp client (hwld 4.0.0 runtime) against zOMSp + vPLC, TIA's DB read/write path
(AID 2550 ValueActual, members 1/3/4/5/6, LIDs), the two zOMSp fixes (patches/), the publish race fix in the CPU, booting from PLCSIM's
store (13 snapshots, retain.o byte-identical after a power cycle) and the remaining deltas.
