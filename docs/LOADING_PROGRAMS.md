# Getting an AX program into the virtual CPU

Two ways. Both run the same MC7+ code.

| | `sld` download, 1500V identity | Direct `.app` load |
|---|---|---|
| Needs AX tools | `sld` | no |
| Start values | the program's | **zero** |
| Global variables DB | yes | **no** |
| Types, names, change log | yes | block names only |
| Use for | the full workflow | quick tests of code |

You need a TLS certificate and key for the OMS+ server in both cases (`cert.pem`, `key.pem`).

## 1. Direct `.app` load

```
python tools/app2oms.py bin/s7/quickstart.app quickstart.oms
python examples/omsp_vplc_host.py --cert cert.pem --key key.pem --device device.json --payload quickstart.oms
```

- `app2oms.py` takes the `.app` file itself or a directory with its contents. It uses the zymatik disassembler to size instance DBs: `third_party/zymatik`, or set `ZYM_ROOT`.
- `--payload` may be repeated. It replaces the program objects of `--device`.
- `--device` is optional for running code. Without it, AX tools cannot connect.
- Look for `download: N bytes, result 0 (rejected blocks)`. The result is the number of code blocks the VM **rejected**, so 0 is good.

Limits: instance DBs are created at the right size but filled with zeros, and the global variables DB is not created. A program that depends on start values or global variables needs way 2.

## 2. `sld` download

```
python examples/omsp_vplc_host.py --cert cert.pem --key key.pem --device device.json --cpu 1500V
```

Then run `sld` against the host as usual. The host prints:

```
CPU identity: 6ES7 585-0AA00-0AB0
OperatingStateREQ 1 -> STOP: 0
program download (full): 59 objects -> CPU, 0 code blocks rejected
OperatingStateREQ 3 -> RUN: 0
```

Why `--cpu 1500V`: SwLoader encrypts code for the CPU type the PLC reports. For a hardware 1500 (such as the 1517 in most captures) the VM gets code it cannot run and rejects every block. For the S7-1500V family SwLoader sends plain MC7+.

- `6ES7 585-0AA00-0AB0` is a nominal number that matches SwLoader's rule for the family (`6ES7 58x`), not an orderable one. `--cpu "6ES7 ..."` sets any other.
- Without `--cpu` the identity in `device.json` is used unchanged. Your file is never modified.
- Bundled device trees live in `devices/`; pass one by bare name, e.g. `--device sld-1517h-166`
  (the 166-object S7-1500 tree sld reads during a full download). `--device <name>` resolves to
  `devices/<name>.json`.
- `--flash DIR` keeps the program across restarts. A saved tree also keeps its identity, so `--cpu` is ignored there: start with an empty directory.
- A full load replaces the whole program. Blocks of the previous one are removed.

## 3. Encrypted code (key store) and encryption at rest

AX SwLoader delivers code for a hardware-CPU identity as class-0x712 AES-256-CTR envelopes, and
PLCSIM keeps code encrypted in its store. The vPLC decrypts an envelope at install using a key
you supply:

```
export ZOMSP_KEY_STORE=keys.json          # {"<keyid-hex-16>": "<key-hex-64>"}
python examples/omsp_vplc_host.py --cert cert.pem --key key.pem --device sld-1517h-166 \
       --flash plc --payload encrypted.oms
```

- The key is yours (your own codec). An unknown key id is logged `NOT decrypted (KeyNotFound)` and
  the block is rejected, exactly as a real PLC rejects a block it cannot decrypt.
- `mc7cpu.log` lists each envelope: `0x712 envelope <keyid>: decrypted N -> M bytes`.
- **Encrypted at rest:** with `--flash DIR` the store keeps the envelope encrypted on disk
  (`SIMATIC.S7S/OMSSTORE/.../<rid>` still begins with the `ef be ad de` magic). On the next boot
  the vPLC reloads from flash and decrypts at compile, so it runs **only if the key store is still
  present** — boot without `ZOMSP_KEY_STORE` and the blocks are rejected.
- This is independent of the reported identity: a 6ES7 517 / 214 / 512 tree all run the same
  encrypted payload once its key is in the store, so `--cpu 1500V` (section 2) and the key store
  are two separate ways to get code accepted.

## Windows

Build (Zig 0.14.1 for z7, 0.17.1 for mc7vm):

```
cd z7     && zig build zomsp -Doptimize=ReleaseSafe
cd mc7vm  && zig build -Doptimize=ReleaseFast
zig cc -target x86_64-windows-gnu -O2 -shared -Iinclude -o bridge/vplc_bridge.dll bridge/vplc_bridge.c ../z7/zig-out/lib/zomsp.lib
```

- The host looks for z7 in `--z7`, then `%Z7_ROOT%`, then `..\z7`.
- libssl: `--tls-library`, then `%ZOMSP_TLS_LIBRARY%`, then the one Python ships (`DLLs\libssl-3*.dll`). The matching `libcrypto-*.dll` must be next to it.
- `ZOMSP_TRACE`, `ZOMSP_WIRE_LOG`, `ZOMSP_FRAGMENT` and `ZOMSP_REPLY_INTEGRITY` now work on Windows too.
- Startup problems print a reason: `zomsp_start error: ...`, `tls: LoadLibrary(...) failed gle=...` (126 = file or one of its dependencies not found, 193 = wrong architecture).
- `port 102 is already in use`: stop the other host, PLCSIM or TIA service first, or pass `--port`.
- A prebuilt set is in `windows-x64/` of the release zip: `zomsp.dll` + `zomsp.lib` go to `z7/zig-out/bin` and `lib`, `vplc_bridge.dll` to `mc7vm/bridge`, `mc7cpu.exe` to `mc7vm/zig-out/bin`.
- Stop the host with Ctrl+C or Ctrl+Break. The SIGUSR1 power cycle is Linux only.

Linux bridge: `gcc -O2 -fPIC -shared -Iinclude -o bridge/libvplc_bridge.so bridge/vplc_bridge.c -L../z7/zig-out/lib -lzomsp -lpthread`
