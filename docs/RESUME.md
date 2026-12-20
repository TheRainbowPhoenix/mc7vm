# Resume note (mc7vm vPLC) - 2026-12-19
Done this round
1. station CASE / after-CASE: index MOVE :DWord on an Int overran the 136-byte instance window (fix in zymatik `_ax_indexed`: CONVERT DInt),
   history[idx] now in the AX indexed form (ADDOFF_GRANT + OFFSET_FOR_INDEX_INIT_2), SlotReal is its own pool (0x19c / 0xc1a, stride 8) as in
   the DLL, an aborted block is reported as diag 9516 (0x252c), CPU binds block LongConstants. station: 482 scans, 0 mismatches, 3 backends.
2. `zig build test` 36/36; lab 500 cycles x 3 backends identical shm, 0 faults; examples/zomsp_cpu_host.py OK.
3. Shared-memory control block: include/mc7ctl.h, src/ctl.zig, `mc7cpu --ctl`, bridge/vplc_bridge.c, examples/zomsp_ctl_e2e.py (PASS x3).
   docs/VPLC_RUNTIME.md section 5.
4. Arrays / structs / UDTs in optimized PLCSIM DBs (TestDebug_new_udt): table format decoded (docs/PLCSIM_STORE_FORMAT.md 5b),
   tools/omsdbtype.py + src/oms.zig MemberTable + src/cpu.zig parseMembers flatten them; test 'PLCSIM optimized DB3 with arrays...'; 37/37.
Open
5. Array of String[10], Array of UDT, Array[0..1,0..2] of Int decoded (docs/PLCSIM_STORE_FORMAT.md 5c), Python + Zig; test added; 38/38.
6. Project4 (== simtemp/g0ltezf3.yaj): Array[0..1,0..9] of Bool (rows byte-aligned) + Array[0..1,0..1] of UDT (ext 6, 108 B); 39/39.
7. Siemens OMSp client on Linux (hwld 4.0.0 libs, tools/omscli, .NET 10) vs zOMSp + vPLC: docs/OMSP_COMPATIBILITY.md.
   zOMSp patch (patches/): nested-Blob GetBlobRemote + SetVariable address lists. CPU: publish keeps pending z7 writes.
   retain.o record 2 decoded from the DLL (CRC over block list); PLCSIM stores boot and round-trip byte-identical (13 snapshots). 40/40.
- Open (OMSp): managed Explore of mapped objects, Logout status, 1024 B value limit, server-side LID resolution, write hook, I/Q/M areas.
- Open (store): the 9-byte field under the retain CRC (DLL RetentiveBlockEntry owner +336), HIERARCHY_n format for writing PLCSIM stores.
- Still open: classic layout of multi-dim Bool (assumed row-aligned; Array[0..3,0..2] of Bool would decide), arrays in FB instance DBs.
- Extra uploads not analysed yet: SIM.zip (PLCSIM C# decompile, 12k files), FileStorage.Server C#, VplcHost memory dump (887 MB), Portal V10.
Also open: startup / interrupt OBs, object deletion, download-in-RUN checks, OMSp symbolic access through z7 symbols.
Environment: Zig 0.17.1 for mc7vm; Zig 0.14.1 (pip ziglang==0.14.1) for the z7 repo (zig build zomsp; zig build); python-snap7 for the e2e.
