# Alarm demo: a LAD block and an ST FB raise and clear alarms; z7 tables, zOMSp alarm subscription, Siemens' Linux client (2026-12-20)

Evidence tiers: [D] Siemens code, [T] tested here, [P] measured on PLCSIM captures, [I] inferred.

## Program
Since the system-call round, Alarm2 comes from a real **Program_Alarm** call (TIA form `CALL :Block_SFB idx 108`, SIG in the call
frame): mc7cpu writes each SIG edge into the control block's event ring, `omsp_vplc_host.py` maps the instance (key = its byte
offset in the z7 image, from `alarm_demo.oms.alarms.json`, written by st2oms) to alarm 2 via `"program_alarm": "Main.fb.alarm2"` in
`alarms.json` and publishes the DAI. Alarm1 still comes from the LAD block's bit `%M10.0`. [T] run_demo: 14 zOMSp alarm events, 14
consistent with the z7 table.

| block | language | what it does |
|---|---|---|
| `AlarmFB` (FB1) | ST (`alarm_fb.st`) | every 2000 ms (`TIME_TCK`, SFC 64) toggles `%M10.1` and feeds it to `alarm2 : Program_Alarm` (SFB 108) = **Alarm2**; every third toggle flips `Phase` `%M10.2`; toggle count in `%MD14` |
| `Main` (FB2, DB1) | ST | calls `AlarmFB` |
| `AlarmLad` (FB3, DB2) | **LAD** (`alarm_lad.xml`, TIA Openness / SimaticML, made by `gen_lad.py`) | N1 `--[Phase]--[/Inhibit %M10.3]--(Alarm1 %M10.0)`; N2 `--[Alarm1]--[Alarm2]--(Both %M10.4)`; N3 `--[Alarm2]--(S Latched %M10.5)` |
| OB123 | generated | calls `Main` and `AlarmLad` with their instance DBs |

Build: `ST2OMS_LAD=examples/alarm_demo/alarm_lad.xml python3 tools/st2oms.py examples/alarm_demo/alarm_fb.st examples/alarm_demo/alarm_demo.oms`.
`tools/st2oms.py` now also compiles LAD / FBD function blocks from a SimaticML export with zymatik's FLD front end. It numbers
them after the ST FBs and calls them from OB123 with their own instance DB. The FB times its alarms with `TIME_TCK` (SFC 64),
so the result does not depend on the cycle time.

## Alarms
Alarm2 comes from `Program_Alarm` (see Program above). For the others the vPLC host supervises the alarm bits listed in `alarms.json` (bit,
id, texts) every 20 ms and publishes each edge as a Diagnostic/Alarm instance, `DAI` (class 2681), to zOMSp's event store
(subsystem 8, domain 1). Alarm subscriptions (`AlarmReference` 2662 linked by 2660 to subsystem 8) receive the DAI in their
notifications.

The DAI has the layout PLCSIM sends [P, capture 024]:

| attribute | content |
|---|---|
| 233 | name |
| 2670 | alarm id (ours: `0x5A4F0000_0000000n`) |
| 2671 | state: 135 coming, 134 going |
| 2672 | 1 |
| 2673 / 2677 | coming / going `{3474 state, 3475 timestamp, 3476 associated values, 3646}` |
| 7917 | change counter |
| 2715 | texts: LCID 0x0409 << 16 \| 1 name, \| 2 text |

PLCSIM's system-diagnostic fields 4079 / 7813 are not sent; their meaning is not known.

## Run (`python3 examples/alarm_demo/run_demo.py --seconds 14`) [T]
```
  t= 1.98s seq 0 Dai_2 coming (#1) Alarm 2: raised and cleared by the ST functio | z7 table Alarm2=1
  t= 4.00s seq 1 Dai_2 going  (#2) ...                                            | z7 table Alarm2=0
  t= 6.01s seq 2 Dai_1 coming (#1) Alarm 1: raised and cleared by the LAD block   | z7 table Alarm1=1
  ...
  t=12.08s seq 6 Dai_1 going  (#2) ...                                            | z7 table Alarm1=0
z7 table changes (M10): 7 states;  zOMSp alarm events: 9; consistent with the table at receipt: 9
Siemens client value subscription: MB10 sequence 00 22 20 37 25 37 20
```
* **z7 tables**: the alarm bits are read straight from z7's process image (`s7_plc_shm`, M area at 0x20000), without any protocol.
* **zOMSp alarm subscription** (our Zig C client from z7): every coming / going edge arrives as a DAI, and each one matches the
  table at the time it is received.
* **Siemens' Linux client** (`OMSp_managed_linux` + `libwrapper_native`): a value subscription on the M area sees every alarm
  state. Its alarm subscription cannot be built: `CreateChildObject(class 2662)` returns `0x98710900041efff2` ClassNotFound
  on the client side, before anything is sent. This SDK cannot construct ASOM classes at all; the same happens with Explore.

## PLC basics through Siemens' Linux client (`python3 examples/alarm_demo/basics_probe.py`) [T]
22 probes: **19 PASS, 3 GAP, 0 FAIL**.

| area | probe | result |
|---|---|---|
| session | TLS login with pinned certificate (hwld sequence), access level 1842 = 1, logout | PASS |
| identity | CPUproxy 49 `IuM0DataActual` 3753 (60 B, `6ES7 517-3HP00-0AB0`), 0xFE7D name `PLC_1` | PASS |
| identity | theCPU 48 name 233 (read by hwld's IdentifyPlc) | GAP: not in the device description (TIA never read it from PLCSIM) |
| state | OperatingState 0x34 [2237, 3486] = 8; mode switch 0xFE7E 4570 = 2 | PASS |
| state | STOP via `OperatingStateREQ` 2167 := 1 -> 4, the program stands still, RUN 2167 := 3 -> 8 | PASS |
| data | DB1 name, GetBlobRemote [2550, 3], StructureModified [2550, 6]; I/Q/M areas | PASS |
| data | write M10.3 (LAD Inhibit) -> Alarm1 held off; write inputs and read back; Q write refused | PASS (see M-area gap below) |
| browse | Explore of the program container | GAP: client-side ClassNotFound |
| subscribe | value subscription on the alarm bits | PASS |
| alarms | alarm subscription | GAP: client-side ClassNotFound; works with our client |
| security | legitimation on an unprotected CPU | PASS (fixed this round: zOMSp used to drop the session with AuthenticationDisabled) |

## What is missing (found by this demo)
mc7cpu / vPLC:
1. **System function calls**: TIA form `CALL :Block_SFC|SFB <callee index> <number>` with the call-frame parameters runs
   (TIME_TCK, RD_SYS_T, Program_Alarm; others go to the host hook `CallHost.sys`). `SUB :Time` is still refused (no DLL template):
   compute in DINT (`TIME_TO_DINT`).
2. **IEC timers**: fixed (2026-12-20). TIA V16 compiles them to the MC7+ instructions TON / TOF / TP (type Time), then ET and
   LD_Q [D: `IECTimer.cs`]. The DLL probes in `never.txt` refused every shape, but none of those probes carried the Time type [I]. mc7cpu runs them natively on the DLL's
   template ids 679..686 while `compile.ext_timers` is on (the default). The instance is 16 bytes in our own layout [I]: +0 start,
   +4 PT, +8 ET, +12 IN, +13 Q. The time base is TIME_TCK's millisecond clock. ST now accepts `clock : TON` multi-instances,
   `clock(IN := .., PT := ..)` and reads of `clock.Q / .ET / .IN / .PT`.
3. **Program_Alarm**: done (system-call round). Alarm2 is a Program_Alarm (SFB 108) whose SIG edges reach zOMSp through the
   control-block event ring; Alarm1 still comes from the host's bit table. ProDiag and SD_1..SD_10 associated values are not done.
4. **Cycle time**: the CPU runs free unless `--cycle-us` is given, as a real CPU does without a minimum cycle time. That
   hardware-configuration parameter is not decoded, so nothing sets it from the device.

zOMSp / host:
5. **M / I area writes** are still a blob written from offset 0. Single-bit writes go through TIS modify jobs, as in TIA.
6. **Active alarms / acknowledgement**: fixed (2026-12-20). While an alarm is active, the host keeps its DAI under the alarm
   subsystem in the device model (`zomsp_device_insert` / `zomsp_device_delete`), and zOMSp answers the relation Explore 2667
   with those objects. An AckJob (class 3636 under subsystem 8, AS_AlarmAcknfy entries) is accepted; the host sets `M11.<id-1>`
   in the z7 table and republishes the DAI. `run_demo.py` acknowledges the active alarms (MB11 = 03). The 2667 Explore itself
   has not been exercised by a client.
7. **Device description holes**: objects TIA never read from PLCSIM (theCPU 48) cannot be served.

Toolchain:
8. `st2oms` accepts LAD / FBD **FBs without interface parameters** only, called from OB123. LAD FCs and calls between ST and
   LAD blocks are not wired.

Siemens' Linux SDK (client side, not ours): no ASOM class construction, so no Explore objects and no alarm subscriptions.
