# TIA Portal captures replayed against our stack (zOMSp + vPLC host + mc7cpu) - 2026-12-19

Input: the three capture archives (`captures.zip`, `captures_start_and_stop_go_online_diag.zip`,
`captures_go_online_and_mess_with_vars.zip`): decrypted S7CommPlus from capture_proxy, one `.py` file per TCP connection
(`peer0_N` = TIA -> PLC, `peer1_N` = PLC -> TIA) plus the proxy's jsonl log. Files are parsed as data (`ast.literal_eval` of each
bytes literal), never executed.

* **Reference set: 96 unique connections answered by PLCSIM** (certificate `PLC-1/Communication-1`, I&M0 `6ES7 517-3HP00-0AB0`,
  firmware V2.9, a 1517H; `6ES7 SIM-01500-APLC`). Program: Main, New_SCL, Discard_me_LAD, Data_block_1 (DB1), User_data_type_1,
  watch tables (TisMonitorJob).
* **Not used as reference: every `*_dummyplc_*` file** (21). Those replies come from a stand-in that claims to be an S7-1200
  (`6ES7 214-1AG40-0XB0 V4.7`), appends `72 01 00 00` trailer frames and sends "Dummy PLC diagnostic stream ready".
* `a/captures/new_2026-09-28/*` duplicates the other two archives (deduplicated by content).

Tool: `tools/capreplay.py`. Per connection it does COTP + InitSsl + TLS like TIA, then sends TIA's requests byte for byte. The only
change is rewriting the PLC's session id, and the ids of objects the PLC created in that session, to ours. Replies are matched by
sequence number and compared with PLCSIM's: status class (OK / error), plus value type for reads. Host: `omsp_vplc_host.py` with
the PLCSIM Project4 payload (our program is not the captured one, so DB contents are not compared).

## Result

| run | requests answered | same status as PLCSIM | ours error where PLCSIM OK | connection dropped by us | connections fully matching |
|---|---|---|---|---|---|
| before (round-3 zOMSp) | 998 | 686 | 281 | 29 of 96 | 11 |
| after the fixes below | 1179 | 768 | 382 | 24 of 96 | 11 |

(More requests are reached after the fixes, so more of them can fail. "Dropped" = zOMSp closed the session.)
**TIA could not go online against our stack**: every go-online sequence reads CPU identity objects we do not serve (below).

## Fixed in zOMSp (all three found only through the captures) [P]
1. **Session attributes TIA writes**: SetVariable on the session object, attributes 306, 323, 1845 (AcquireToken) and 1903.
   TIA reads 1903 and writes the value back. PLCSIM accepts all four; zOMSp rejected them and dropped the session at the
   4th request of **every** connection. Now stored per session and read back.
2. **Integrity counters across a reconnect**: TIA continues its counters on a reconnect (first read 4, first write 9 in a new
   session). PLCSIM accepts that. zOMSp now takes each counter's first value as the start and enforces +1 from then on, so
   replaying a request is still rejected.
3. **Explore with TIA's instance-of filter**: TIA sends filter operation 8 with address count 1 and address 0; the native SDK sends
   count 0. zOMSp now accepts both instead of dropping the session (InvalidAddress).

## Still failing (what a vPLC needs for TIA)
Requests that make zOMSp drop the session, where PLCSIM answers OK:

| connections | request | what it is (ASOM ids from `OMSp_ASOM.dll` [D]) |
|---|---|---|
| 12 | CreateObject class 1750 under the session (11, named "RFA..."), SessionTisJob 2709 (watch table monitoring), Backup 8030 under theCPU, TextContainer 4672 under ASRoot | client-side objects TIA creates; zOMSp registers no such classes (ClassNotRegistered) |
| 4 | BeginSequence creating a DLTransaction (class 1700) | **TIA's download**; zOMSp needs an activator, and the vPLC host registers none (it takes code via its own object 2000/42) |
| 3 | SetMultiVariables on a subscription with references to alarm/diagnostic objects | UnsupportedReference |
| 3 | SetVarSubStreamed theRoot (201) attributes 415/416; SetVariable on an unknown attribute | core OMS attributes (password change: 415/416) |
| 1 | SetVariable 0xFE80 `CPUexecUnit.OperatingStateREQ` (2167) | **STOP/RUN from TIA**; object not present |
| 1 | SetVarSubStreamed with a value form zOMSp rejects (InvalidValue) | start/stop diagnostics session, request 104 |

Requests that get an error status from us but OK from PLCSIM (session survives), 382 in total. Almost all are CPU model objects we
do not serve:
* identity: `IuM0DataActual` (3753) on 0xFE7D / 0x31 / 0xFE8C... (order number, serial, firmware), names (233) of 0xFE7D
  "CPUproxy", 0xFE7E/0xFF46 "PLC_1"/"CPUcommon", ASRoot `ESversion` 2459 / `AOMVersion` 2461, 4063..4065 (I&M1..3);
* state: `HWObject.DIS` 2237 / `AS_DIS.OperatingState` 3486 (0xFE7B, 0xFF43, 0x34), `CPUcommon.CPUSwitch` 4570, `SystemTime` 2421,
  `HCPUredCtrl.RedundancyRoleActual` 8377, `centralIOsystem.HDevCoiningActual` 8133;
* program: `PLCProgram.OfflineChange` 3746 (rid 3 exists, attribute missing), `ESSourceInfo.MainContainer` 4275,
  `ContainerChanges.ObjectsSignature` 8137, `ReleaseMngmtRoot.TIAInfoTexts` 8342;
* 69 Explores of objects we do not have (ASRoot, 0x72, program/alarm containers);
* GetLink, GetMultiVariables on 0xFE7D.

## What it would take
1. A CPU object tree (theCPU / CPUproxy / CPUcommon / exec unit / HW objects with I&M, operating state, system time) filled from
   the downloaded hardware configuration. The values PLCSIM gave are in the captures [P]. Serving them as a fixed profile would
   only match this one project and this PLCSIM's serial number, so that was not done.
2. OperatingStateREQ -> vPLC STOP/RUN (the CPU control block already supports both); DIS/OperatingState -> vPLC state.
3. TIA's download: DLTransaction (class 1700) + ASOM objects -> mc7cpu (zOMSp activator hook -> vPLC host).
4. Watch tables: SessionTisJob (2709) + TisSubscriptionRef (`IncrementNotificationCredit` 2711) - TIA's monitoring path,
   separate from the plain subscriptions that work today.
5. Client-side class 1750, alarm/diagnostic subscriptions, password change (theRoot 415/416).

Known capture artifact: in the two `change_password` captures TIA's request carrying the new password (`peer0_8`) is missing; only the
PLC's reply is there. So TIA's following logout carries a counter two ahead of what we saw, and zOMSp rejects it (InvalidIntegrity).

## Commands
```
python3 tools/capreplay.py --port PORT --cert server-cert.pem CAPTURE.py [...] --json out.json
```

## Round 6 (current): all 96 PLCSIM connections replayed to the end

Full chronological replay (96 connections, 18 068 requests, device = `devices/plcsim-1517h-v29.json`, host
`examples/omsp_vplc_host.py`):

| run | requests replayed | same status as PLCSIM | reply byte-identical | sessions dropped by zOMSp | connections with every status matching |
|---|---|---|---|---|---|
| round 5 hand-off | 1 101 | 1 058 | 802 | 21 | - |
| **round 6** | **18 068** | **18 010 (99.7 %)** | **16 780** | **0** | **89 of 96** |

Reply framing is the PLC's: flags byte 0x34 (0x36 for the session CreateObject), PLC integrity rule (read reply 2*reads + last write,
write reply 2*writes + last read), full fragments of 979 bytes, session attribute 1903 = 1017, one notification sequence counter per
session, the reference-list version in every notification [P]. 135 replies still differ in framing (PLCSIM cuts some long Explore
replies at 972..978 bytes; we always fill 979) [P, rule not found].

Remaining byte differences (1 179 replies) are CPU state, not protocol: revision / change counters of program objects, the random
session challenge, DB contents, and objects TIA's other connection created (below).

New in round 6 (zOMSp unless noted):
* **Watch tables (TIS jobs)** - `src/zomsp/tis.zig`, host executor `tools/tisjob.py` [D: AX.Simatic.Monitor TIS tokens and result
  layout, PlcSim VariableService encoders; P: 14 683 PLCSIM results]. TisMonitorJob / TisModifyJob (2709) under the session,
  TisSubscriptionRef (2712, link 2697) inside a subscription, SetMultiVariables / SetVariable on 2687 (enable) and 2711 (credit),
  one run per credit, one notification per run with every subscribed job attribute (2695 result, 2692 credit, 2688 enabled) in
  ascending handle order plus the reference section, GetLink(0x0b, 2699) = job list, GMV 2689 / 2691 / 3626. The host executes
  the token string against the vPLC memory: DB classic / retain / volatile sections (optimized DBs through the member layout) and
  I/Q/M, monitor (values, validity 0x0F, valid count) and modify (writes, validity flags, sequence number from JobTypeSeqNr).
  Result: our 14 688 results have the PLCSIM header / length sequence (99.98 % identical); after TIA's own modify jobs, the
  monitored values are byte-identical to PLCSIM's (5 978 results identical; the others differ in DB contents the captures started
  with). Program status (TisWatchJob, type 6) and block stack (type 5) jobs answer header-only: the vPLC does not trace code [I].
* **RFA Manager (class 1750)** under the session: created / invoked (methods 1, 6, 7, 8) / read (1771, stream byte 1) / deleted
  with PLCSIM's replies; method 6 with a file name answers PLCSIM's "not found" status [P].
* **CPU backup (class 8030 under theCPU)**: PLCSIM's protocol (create status 0x02A6822200000000, 8 KiB reads of 8034 with
  0x01A0822200000000, last chunk 0x00D1822200000001) [P]. The content is **our** device model image (`ZOMSP-BACKUP 1` + ZDEV),
  not a Siemens backup file: TIA stores it, it cannot be restored into a real CPU.
* **Alarm / diagnostic subscriptions**: AlarmReference children (2662) also without a host event store (no alarms are raised), new
  attribute 7731; reference lists in both forms: bit 31 set = complete list, clear = references added (0x00030000 after
  0x80020000) [P]. Relation explores of objects outside the device model (e.g. 2667 active alarm instances) answer an empty list.
* **Password change**: theRoot (201) 415 (legitimation, Blob with the password) and 416 (protection configuration) answered like
  PLCSIM, including its error status for an empty 416 (...30 right after 415, else ...2f) [P]. The configuration is kept in memory
  only (never exported, never served). TIA-written passwords are **not enforced**: the verifier construction is not known [I];
  zOMSp's own password mode (`zomsp_password` / `zomsp_user_password`) is what protects access.
* **STOP/RUN**: TIA's OperatingStateREQ on the exec unit reaches the CPU (host log: `OperatingStateREQ 1 -> STOP`, `3 -> RUN`);
  DIS / OperatingState follow the CPU on 0x34 / 0xFE80 / 0xFE7B. 0xFE7D is not live (PLCSIM reports 0 there) [P].
* **TIA download**: application sequences 3 / 4 / 5 (type descriptions, create blocks, delete blocks) accepted without a host
  sequencer, reply echoes the object (`00 12 <rid>`) [P]; long downloads are complete when their objects and trailer are (TIA puts
  shorter frames inside them, e.g. 963, 960, 922 for a 365 KB text container); system objects (rid < 0x10000) downloaded again keep
  their runtime attributes, children and attribute order [P].
* Reconnect: a session named in InitSsl gives its counters to the new session's first replies; each counter's first value is free.
* A write to an object / attribute the CPU does not have answers an error status instead of dropping the session.
* Session worker stack 8 MiB (16 subscriptions, 4 TIS jobs per session).
* `tools/capreplay.py`: TPKT bytes kept across socket timeouts (lost header bytes broke TLS under notification load), multi-packet
  requests sent before waiting, TIS result comparison.

Still different from PLCSIM (89 of 96 connections match every status):
* 024: 26 requests read TIS jobs **of the other TIA connection (025)**; in PLCSIM jobs are CPU-wide, in zOMSp per session, and a
  sequential replay runs 024 before 025 anyway.
* 047: 0x73 attribute 4711 (PKI key material, left out of the device file on purpose), 0x89421f00 / 0x8a350fff exist in our tree but
  were deleted in PLCSIM by then (first-seen extraction), SetVariable 0xE2 (object not in any capture).
* 013 / 033 / 034: reply values only (counters); `change_password` 1/2: the captured request carrying the new password is missing.
* TIA's PLCSIM-compiled code blocks are encrypted envelopes and are refused by the CPU (data blocks and UDTs load) - unchanged.

Other checks (this round): zOMSp unit tests 18/18; z7 suites mapped, wire, transactions, invoke, authentication, streaming,
activation (`ZOMSP_REPLY_INTEGRITY=sdk`) pass; native harness passes; `examples/zomsp_gaps_e2e.py` 0 failed;
`examples/vplc_lifecycle_e2e.py` 0 failed.
