# zOMSp + vPLC vs. Siemens' OMSp stack and the PLCSIM store - what works, what does not (2026-12-19)

Evidence tiers: **[D]** read in Siemens code (V16 sources, OMSp_managed_linux sources, vPLC 1200 DLL decompilation), **[T]** tested
here with Siemens' own binaries, **[P]** measured on PLCSIM data, **[I]** inferred.

## 0. Is zOMSp open source? Where does libwrapper_native.so come in?
zOMSp is entirely our code (Zig, in z7's `src/zomsp`): protocol, sessions, integrity, subscriptions, legitimation. It links only libc;
TLS comes from the system's **OpenSSL** (`libssl.so.3`, dlopen'ed by `tls_bridge.c`, path passed to `zomsp_start`). Nothing of
Siemens is linked or loaded by zOMSp, the vPLC host or mc7cpu.
`libwrapper_native.so` (Siemens, md5 8216b223..., identical in hwld 4.0.0 and z7's `TESTS/omsp/native`) is used **only by the test
harnesses**, as the reference client/server that zOMSp is checked against. It is never needed to run the stack.

## 1. Siemens' Linux OMSp client against zOMSp [T]
Client = `ax-as-s7-hwld 4.0.0` runtime: `libwrapper_native.so` and `OMSp_managed_linux.dll` (.NET, `Siemens.Automation.OMSPlus.Managed`),
driven by `tools/omscli` with the session sequence of hwld's `AX.Simatic.OMS.Utils.SessionHandling.OnlineSessionBase.Connect` (read from
its IL): `CreateSession(remote "::IP:SIMATIC-ROOT-ES:6.0", local "6::IP:6.0:6.0:")`, `Init`, `SetLoginData(Role 2)`,
`TLSSetVerificationCallback` (accept = certificates_ok && address_ok), `TLSSetEndEntityCertificate(pinned DER)`, `Login`. No license
check is involved in a client session; nothing in Siemens' binaries was modified.

Regression: `examples/zomsp_gaps_e2e.py` (managed client) and `examples/vplc_lifecycle_e2e.py`; in z7, `TESTS/omsp/native/run.py`
(native client and native server, both directions, 8 MiB stream) and `mapped/wire/transactions/invoke/authentication/streaming/
activation` - all pass with `patches/zomsp-open-stack.patch`.

| gap (previous round) | status | what was wrong / what changed |
|---|---|---|
| Explore of a DB fails, session unusable | **client limitation [T], not fixed in zOMSp** | the Linux SDK cannot construct *any* ASOM class (2574 DB, 2595/2621/2602 areas, 2520, 2541 ... all `0x98710900041efff2` ClassNotFound in the native engine, also without zOMSp). zOMSp's Explore answer is well-formed; the client fails building the object. A real PLC serves the same classes, so Explore of PLC objects should fail the same way with this SDK [I]. Use attribute reads (as hwld does) instead. |
| Logout `0xa2013b002bd0ff88` | **fixed [T]** | DeleteObject(session) now answered like the native server: `34 <0x202380000088002d> <rid> <u32 0>`, no integrity part. Logout returns 0. |
| 1024-byte value limit | **fixed [T]** | values come from a host provider (no shm slot); messages longer than 963 B are sent as `72 VV len part` fragments like the native server (the native client drops any frame > 4096 B). Verified 556, 788, 1024, 8192, 4096...60000 B. Limit now: 64 KiB per message (`wire.limit`). |
| nested members | **fixed [T]** | provider resolves any path up to 8 ids: struct, UDT, arrays (incl. 2-D, UDT-array element member), string arrays; reads and writes. |
| no write notification | **fixed [T]** | `zomsp_provider()` C ABI: read *and write* callbacks per RID range; writes are delivered after the integrity check, the callback's status goes back to the client; no polling race. |
| I/Q/M not exposed | **fixed [T]** | RIDs from Siemens' `OMSp_ASOM.dll` [D]: theIArea 80, theQArea 81, theMArea 82 (also S7Counters 83, S7Timers 84), ValueActual 3736 member 3 = bytes (I/Q 1024 B, M 8192 B). Q writes are refused (the CPU owns Q). Byte-addressing inside an area is [I]. |
| subscriptions on DB values | **tested [T]** | initial value + one notification per change, also for a change made by another client; DB blob subscription at 10/s. |
| protection levels | **tested [T], behaviour changed** | before login a read/write is answered per request with `0x80208300199aff9c` (AccessDenied / ServiceAccessDenied, decoded with the native `OmsGet*` functions) instead of dropping the session; the client then logs in on the same session. Modern password and UAC user (access levels 4 -> 1) work. z7's `authentication.py` updated accordingly. |
| TIA download path | **not testable here** | needs TIA (StartTransaction class 1700 + ASOM objects). Our own download (stream 2000/42) is tested, see section 3b. |

## 2. How TIA reads and writes a DB online [D] (V16 `Siemens.Simatic.Lang.Load`)
* AID 2548 = DB `ValueInitial`, AID 2550 = DB `ValueActual`; both a struct with member 1 = type-description RID, 3 = classic, 4 = retain,
  5 = volatile buffer, 6 = `StructureModified` (u64) (`OmspBlock.GetDBBuffers`, `ASOM_v1/DB.cs`).
* Snapshot read (`OnlinePlusDbValuesHandler.ReadPlusDbValuesRemote`): `GetBlobRemote(dbRid, [2550, 3|4|5])` +
  `GetVariableSubrangeRemote(dbRid, [2550, 6])`. Write (`WritePlusActualValuesRemote`): one SetMultiVariables with the three blobs.
* Member LIDs in PLCSIM's type tables start at 9 [P], above the struct's system members 1..6; a member is addressed `[2550, lid, ...]`.
* `GetBlobRemote` on the wire [T]: GetVarSubStreamed `[2550, n, 0xfffffff9]` (length), then `[2550, n]` (value).
  `SetVariableSubrangeRemote` sends SetVariable (0x4f2) with the whole address list.

## 3. vPLC behind zOMSp (`examples/omsp_vplc_host.py`) [T]
mc7cpu (control block) runs the program; every DB is served as object RID 0x8a0e0000+n, class 0xA0E, AID 233 name, AID 2550 ValueActual
(1, 3, 4, 5, 6 + every top-level scalar member by LID), rebuilt every 20 ms from the z7 shm (optimized blobs through the PLCSIM member
table); client changes are written back into the shm and taken by the CPU. Payload: ST `station` (instance DB10) + PLCSIM DB3.

Passing (managed client): DB name; `[2550,1]` = 0x92000003; `[2550,6]` = PLCSIM's StructureModified; `GetBlobRemote` 3/4/5 = PLCSIM's
start-value buffers byte for byte; LID reads (Real, Bool, retain and non-retain); LID write `[2550,0x0b] := 12.5` reaches the CPU,
neighbour untouched; TIA-style retain-buffer write (`entry_optim1 := 1.25`); station DB10 counters advance and react to I0.0; warm
restart keeps the retain member (1.25) and resets the non-retain one (42.42).

Since then the host serves everything through the provider API: DBs as class 2574 under thePLCProgram (3, class 2520), name 233,
2550/2548 with system members 1/3/4/5/6 and every member LID path; areas 80/81/82; program download object 2000/42.

## 3b. Lifecycle: retain across reboots, live program update [T] (`examples/vplc_lifecycle_e2e.py`)
Station v1 (ST, `VAR RETAIN totalCycles`) + PLCSIM Project4 DB3, flash directory kept between runs, power off = SIGTERM
(controlled shutdown writes `retain.o`).
* boots 2..N from flash only: retain members (Real, array element, struct member, UDT member) = last written values; non-retain back
  to start values; the program's `totalCycles` keeps counting across power cycles while `cycles` restarts; warm restart in RUN keeps
  retain and resets non-retain.
* live update: station v2 (same interface, new logic: QB1 = mode + 10) downloaded over OMSp by our own client while v1 runs: outputs
  switch (QB1 1 -> 11, ~1.8 s), **DB data kept** (DB10 counters continue - a re-downloaded DB with an unchanged structure keeps its
  actual values, like a TIA download without re-initialization; ASOM `DB.KeepActualValues` 4687 [D]; structure identity =
  StructureModified 7733 / ValueInitial member 6), DB3 retain untouched; reboot runs v2 from flash.
* a DB whose structure changed is laid out again from its new start values.
* every check passes (5 boots and 3 boots runs); retain.o ends at 10256 B.

## 3c. "Go online"
* `GO_ONLINE_1.zip` holds no packet capture: it contains s7onlinx DLLs and decompiled `Siemens.Automation.OnlineAccess*` sources.
  No pcap/pcapng is in any upload, so there is nothing to replay or cross-check yet.
* What hwld reads when it identifies a PLC [D] (IL of `IdentifyPlc` / `GetPlcModuleIdent`): rid 49 (theCPUproxy) [3753 IuM0DataActual,
  19], rid 48 (theCPU) 233 and [2360, 4101]; session attributes 1843 (active protection), 1842 (effective access level), 1845
  (AcquireToken, write), 2459 (SetESVersion). zOMSp answers 1842 today (1843, 1845, 2459 and rid 48/49 are not served: their contents
  would have to be invented). A capture of a real go-online would give them.
* hwld's `load` cannot be run without a valid Siemens license file (its "Invalid root in certificate chain" check); that check is
  not patched or bypassed.

## 3d. TIA Portal captures [P]
Decrypted TIA <-> PLCSIM 1517H captures replayed against our stack: `docs/TIA_CAPTURE_REPLAY.md` (`tools/capreplay.py`).
Round 6: all 96 connections replayed to the end, 18 010 of 18 068 requests with PLCSIM's status (16 780 byte-identical replies),
no session dropped, 89 of 96 connections matching every status. zOMSp now answers like the PLC on the wire (flags 0x34, PLC
integrity rule, 979-byte fragments, 1903 = 1017, per-session notification sequence, reference-list version in notifications) and
serves: the CPU device model, watch tables (TIS monitor / modify jobs executed by the host), TIA's RFA Manager, the CPU backup
protocol (our content), alarm / diagnostic subscriptions without alarms, password change attributes (not enforced),
STOP / RUN from TIA, and TIA's download (transactions and application sequences 3 / 4 / 5). The native-SDK conventions stay available
with `ZOMSP_REPLY_INTEGRITY=sdk` (the z7 suites use it).

## 4. Remaining deltas (zOMSp / vPLC vs. Siemens)
1. Explore of ASOM objects with Siemens' Linux SDK (client-side ClassNotFound, section 1).
2. TIS jobs are per session (PLCSIM: CPU-wide); TIA-written passwords are stored, not enforced; program status / block stack TIS jobs
   return no data; some long Explore replies are fragmented at 979 where PLCSIM cuts at 972..978.
3. Addressing details marked [I]: byte addressing inside I/Q/M, 1-based array element ids, strings served as WString.
4. 64 KiB per OMSp message (the native SDK also streams larger values in parts).
5. UAC: a wrong user name with a right password is not distinguished from a right one in the access level reported (returns 0).
6. The z7 mapped shm slots are still 1024 B; values larger than that need the provider API.

## 5. OMSSTORE / retain.o compatibility
Boot from PLCSIM's own store (13 snapshots incl. Project4) [T]:
* every object file parses; DBs, types, arrays/structs/UDTs land at their TIA standard addresses (Project4 DB3 values as in TIA);
* code blocks are rejected (diag 33023): their `Code` is the 0x712 encrypted envelope; the OB then reports 8206 like the DLL;
* no file in the store is added, removed or changed by boot + power-off, and **`retain.o` is byte-identical after a vPLC power cycle**
  (all 13 snapshots).

retain.o record 2 [D] (vPLC DLL `RetentiveBlockList`, `sub_1018C890`, CRC `sub_101F32C0` / table `sub_101F31D0`):
`u32 CRC | u32 LE total | retain data of every block concatenated`; CRC = MSB-first CRC-32, poly 0x04C11DB7, **init 0x04C11DB7**, no
final xor, over a 9-byte field at +336 of each retentive block's owner object (no block -> 0x04C11DB7 = `b7 1d c1 04`). The CRC
covers the block list, not the data. The vPLC now reads this layout (split in DB-number order [I]) and, when the file came from PLCSIM
with the same DBs, writes it back in this layout with PLCSIM's CRC (byte-identical, test in `tests/cpu_test.zig`).
* **Delta**: the 9-byte field is not identified, so for a *new* set of retentive DBs the vPLC cannot compute PLCSIM's CRC and writes
  its own `[RID][len][blob]` entries instead; PLCSIM would most likely treat that as invalid retain data [I].
* Not verifiable with the data here: every snapshot's retained data equals the start values (no retained value was changed in PLCSIM).

Objects written by a vPLC download [P]:
* same RID -> identical attribute set (117/117 objects of the Project4 payload);
* layout differs: one file per object named by RID, folder from the RID; PLCSIM names files by sequence number, bundles all type
  descriptions in one class-0x219 file, keeps companion objects in `1/` and indexes everything in `HIERARCHY_n` (parent 0xC9, count,
  then per object: flags, RID, class, file number, offset - format not fully decoded). The DLL rebuilds its tree with
  `read_hierarchy` / `create_object` [D], so **objects the vPLC writes into a store are most likely not loaded by PLCSIM** [I]. Our
  reader accepts both layouts.
* PLCSIM stores also hold hardware configuration, technology objects, text lists etc. (80 objects in Project4) that the toolchain
  does not produce.

## 6. Commands
```
apt-get install dotnet-sdk-10.0                       # hwld 4.0.0 targets net10.0; OMSp_managed_linux is net8.0
cd tools/omscli && dotnet build -c Release -o out && cp $HWLD/bin/runtimes/linux-x64/native/libwrapper_native.so out/
patch -p1 < patches/zomsp-open-stack.patch                                       # in z7, then zig build zomsp + zig build
python3 TESTS/omsp/native/run.py --binary zig-out/bin/zOMSp --cc zig          # in z7
python3 examples/zomsp_gaps_e2e.py                                               # managed client vs our stack
python3 examples/vplc_lifecycle_e2e.py --boots 5                                 # retain / reboot / live update
```
