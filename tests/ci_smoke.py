"""Exercise the installed binaries, shared files, and flash restart on both CI platforms."""
import ctypes
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "zig-out"
EXE = ".exe" if os.name == "nt" else ""


def run(program, *args):
    exe = OUT / "bin" / (program + EXE)
    result = subprocess.run(
        [str(exe), *map(str, args)], check=True,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, errors="replace", timeout=60,
    )
    print(result.stdout)
    return result.stdout


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


with tempfile.TemporaryDirectory(prefix="mc7vm smoke ") as tmp:
    work = Path(tmp)
    # A non-ASCII path containing spaces exercises allocator-backed Windows argv.
    block = work / "add é.bin"
    block.write_bytes(bytes.fromhex("f02009981898089810"))
    out = run("mc7run", "--backend", "x64", "--repeat", "2", block)
    require("fault=null" in out and "bench " in out, "runner or benchmark failed")
    if os.name == "nt":
        require("backend=predecoded" in out, "Windows must use the interpreter fallback")

    package = work / "package é.json"
    package.write_text(json.dumps({
        "name": "CI", "main": "OB1", "cycle_us": 1000,
        "blocks": [{"name": "OB1", "nodes": [{"term": {"k": "ret"}}]}],
    }), encoding="utf-8")
    shm = work / "plc é.shm"
    out = run("mc7plc", package, "--shm", shm, "--max-dbs", "1",
              "--seconds", "0.02", "--cycle-us", "1000")
    require("stopped after" in out, "cyclic PLC failed")
    require(shm.stat().st_size == 327680 + 65536, "PLC mapping has wrong size")

    flash = work / "flash é"
    cpu_shm = work / "cpu é.shm"
    common = ("--flash", flash, "--shm", cpu_shm, "--max-dbs", "1",
              "--cycles", "2", "--cycle-us", "1000")
    out = run("mc7cpu", *common, "--download", ROOT / "tests" / "data" / "io_ob.oms")
    require(re.search(r"ran 2 cycles.*4 OB runs, .*0 faults", out), "CPU scan failed")
    require(cpu_shm.stat().st_size == 327680 + 65536, "CPU mapping has wrong size")
    # Boot the persisted objects without a download.
    out = run("mc7cpu", *common)
    require(re.search(r"ran 2 cycles.*4 OB runs, .*0 faults", out), "flash restart failed")

    ctl = work / "ctl é.shm"
    out = run("mc7cpu", *common, "--seconds", "0.02", "--ctl", ctl,
              "--ctl-capacity", "4096")
    require("0 faults" in out, "controlled CPU scan failed")
    data = ctl.read_bytes()
    require(len(data) == 8192, "control mapping has wrong size")
    require(struct.unpack_from("<III", data) == (0x4C54434D, 1, 4096),
            "control block header is invalid")
    require(struct.unpack_from("<I", data, 92)[0] > 0, "missing CPU process ID")

# The native C ABI library must load and expose the existing symbols.
name = "mc7vm.dll" if os.name == "nt" else "libmc7vm.so"
libraries = list(OUT.rglob(name))
require(len(libraries) == 1, f"expected one {name}, found {libraries}")
lib = ctypes.CDLL(str(libraries[0]))
lib.mc7vm_last_status.restype = ctypes.c_uint32
require(lib.mc7vm_last_status() == 0, "C ABI status call failed")
print("Installed binary smoke tests passed")
