#!/usr/bin/python3
# SPDX-License-Identifier: MIT
"""Probe the same historical cp314 consumer through an Asahi629 round trip."""

import argparse
from bz2 import compress as bz_compress, decompress as bz_decompress
from compression import zstd
from decimal import Decimal
import hashlib
import importlib
from importlib.machinery import ExtensionFileLoader
import importlib.util
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import sys
import sysconfig
import zlib

ABI = "cpython-314-aarch64-linux-gnu"
LIBPYTHON = Path("/usr/lib/libpython3.14.so.1.0")
INTERPRETER = Path("/usr/bin/python3.14")
SITE = Path("/usr/lib/python3.14/site-packages")
DYNLOAD = Path("/usr/lib/python3.14/lib-dynload")
VERSIONS = {"baseline": "3.14.7", "candidate": "3.14.8", "restored": "3.14.7"}
LIBRARY = {
    "3.14.7": (6995416, "7e88cb35da4d8fc0fd4c3f595483f98765ee59e23ef43d9eb3ebd1e1c5432c65"),
    "3.14.8": (5946832, "3bd9503a5f35b4007afa2227732d177020f4df43497412a4c5707f7d52597973"),
}
EXECUTABLE = {
    "3.14.7": (67720, "c6bc1ef497b896b7575c546b13f9bafe52e2066f184fdd3fec6af4b5b6349947"),
    "3.14.8": (67744, "3450bb01554c38183e33c23898163e2b6368ec0ff92a6aedb02c54107e6afd38"),
}
DBUS = {
    "_dbus_bindings": (220960, "3767a3e6ee051af8c14282aaa284aa770b0ec3360a12d47f042da2a536fc10ad"),
    "_dbus_glib_bindings": (67832, "b6c7d771ac5bf4a5dd144090bbe91a3621385792588287155cacb5be0315ff9d"),
}
TKINTER = (69376, "dba3139d15315050dfacab1f8417e894aa3173ba4626d47aaed4600043342b6f")
TCL_LIBRARIES = {
    "/usr/lib/libtcl8.6.so": (2186160, "f047f775974ea6cf4d8c51663fd57bec1db68012b78aaf60320e7f8848fcb60e"),
    "/usr/lib/libtk8.6.so": (1678376, "3ab9ee7074d5412c2648db3d84c6faf72ad040a659994fa3c0fad3b9658d040b"),
}
SENTINEL = b"VALUE = 'asahi629 operator-owned venv sentinel'\n"
CALLER = r'''/* SPDX-License-Identifier: MIT */
#include <Python.h>
#if PY_VERSION_HEX != 0x030e07f0
#error Historical caller must compile with the exact Python 3.14.7 headers
#endif

static PyObject *identity(PyObject *self, PyObject *unused)
{
    (void)self;
    (void)unused;
    PyObject *values = Py_BuildValue("[iii]", 2, 5, -3);
    if (values == NULL)
        return NULL;
    long sum = 0;
    for (Py_ssize_t i = 0; i < PyList_GET_SIZE(values); ++i)
        sum += PyLong_AsLong(PyList_GET_ITEM(values, i));
    Py_DECREF(values);
    return Py_BuildValue("(ssl)", PY_VERSION, Py_GetVersion(), sum);
}

static PyMethodDef methods[] = {
    {"identity", identity, METH_NOARGS, NULL},
    {NULL, NULL, 0, NULL}
};
static struct PyModuleDef module = {
    PyModuleDef_HEAD_INIT, "historical_caller", NULL, -1, methods,
    NULL, NULL, NULL, NULL
};
PyMODINIT_FUNC PyInit_historical_caller(void)
{
    return PyModule_Create(&module);
}
'''


def require(condition, message):
    if not condition:
        raise ValueError(message)


def pin(path, max_bytes=16 << 20):
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= max_bytes,
            f"Expected bounded regular file: {path}")
    with path.open("rb") as stream:
        current = os.fstat(stream.fileno())
        require((current.st_dev, current.st_ino, current.st_size) ==
                (before.st_dev, before.st_ino, before.st_size), f"File identity changed: {path}")
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
        after = os.fstat(stream.fileno())
        require((after.st_size, after.st_mtime_ns, after.st_ctime_ns) ==
                (current.st_size, current.st_mtime_ns, current.st_ctime_ns), f"File bytes changed: {path}")
    return {"bytes": before.st_size, "sha256": digest}


def expect_elf(path, expected=None):
    observed = pin(path)
    if expected is not None:
        require((observed["bytes"], observed["sha256"]) == expected, f"Archive member differs: {path}")
    with path.open("rb") as stream:
        header = stream.read(20)
    require(header[:7] == b"\x7fELF\x02\x01\x01" and header[18:20] == b"\xb7\x00",
            f"Expected AArch64 ELF64: {path}")
    return {"path": str(path), **observed}


def image_mapped(rows, path, info):
    for row in rows:
        fields = row.split(maxsplit=5)
        if len(fields) != 6 or fields[5] != str(path) or "x" not in fields[1]:
            continue
        major, minor = (int(part, 16) for part in fields[3].split(":"))
        if (major, minor, int(fields[4])) == (os.major(info.st_dev), os.minor(info.st_dev), info.st_ino):
            return True
    return False


def mapped_elf(rows, path, expected=None):
    result = expect_elf(path, expected)
    require(image_mapped(rows, path, path.stat()), f"Executable mapping differs: {path}")
    return result


def owned_work(work):
    require(re.fullmatch(r"/var/tmp/interpreters-[a-f0-9]{32}/python", str(work))
            and work.resolve(strict=True) == work, "Expected the private nonce-bound Python workspace")
    info = work.lstat()
    require(os.getuid() == os.geteuid() != 0 and os.getgid() == os.getegid() != 0
            and stat.S_ISDIR(info.st_mode)
            and (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) ==
            (os.getuid(), os.getgid(), 0o700), "Expected the ordinary-user-owned 0700 workspace")
    source = Path(__file__).lstat()
    require(stat.S_ISREG(source.st_mode) and source.st_uid == 0 and not source.st_mode & 0o022,
            "Expected root-owned read-only-to-workers probe source")
    require(os.uname().machine == "aarch64" and os.sysconf("SC_PAGE_SIZE") == 16384
            and sys.flags.isolated and sys.dont_write_bytecode, "Expected isolated AArch64 16 KiB probe")


def run_checked(argv, work, *, timeout=45):
    process = subprocess.run(argv, cwd=work, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TZ": "UTC",
                                                 "HOME": str(work), "TMPDIR": str(work)},
                             stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout)
    require(len(process.stdout) <= 16384 and len(process.stderr) <= 16384, "Probe output exceeded bound")
    if process.returncode:
        raise ValueError(f"{argv[0]} failed ({process.returncode}): {process.stderr[-2048:].decode(errors='replace')}")
    require(not process.stderr, f"Unexpected stderr from {argv[0]}")
    return process.stdout


def artifacts(work):
    venv = work / "venv"
    return {"caller": work / "historical_caller.so", "venv_config": venv / "pyvenv.cfg",
            "sentinel": venv / "lib/python3.14/site-packages/asahi629_probe_sentinel.py"}


def fixture_reference(path):
    info = path.lstat()
    require(info.st_uid == os.getuid() and info.st_gid == os.getgid() and info.st_nlink == 1,
            f"Expected ordinary-user fixture ownership: {path}")
    return {**pin(path), "device": info.st_dev, "inode": info.st_ino, "mode": stat.S_IMODE(info.st_mode)}


def fixture_snapshot(work):
    return {name: fixture_reference(path) for name, path in artifacts(work).items()}


def make_fixture(work):
    require(not any(work.iterdir()) and sys.version_info[:3] == (3, 14, 7),
            "Baseline is a fresh Python 3.14.7 fixture")
    run_checked(["/usr/bin/python3", "-I", "-B", "-m", "venv", "--symlinks",
                 "--system-site-packages", "--without-pip", str(work / "venv")], work)
    paths = artifacts(work)
    paths["sentinel"].write_bytes(SENTINEL)
    (work / "caller.c").write_text(CALLER, encoding="ascii")
    run_checked(["/usr/bin/gcc", "-O2", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
                 "-I/usr/include/python3.14", "caller.c", "-L/usr/lib", "-lpython3.14",
                 "-o", str(paths["caller"])], work)
    (work / "fixture.json").write_text(json.dumps(fixture_snapshot(work), sort_keys=True))


def load_caller(path):
    spec = importlib.util.spec_from_file_location("historical_caller", path)
    require(isinstance(spec.loader, ExtensionFileLoader), "Expected compiled historical caller")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    compiled, runtime, result = module.identity()
    require(compiled == "3.14.7" and runtime == sys.version and result == 4,
            "Historical C consumer failed against the installed interpreter")
    return compiled


def extension_path(module, expected):
    require(isinstance(module.__loader__, ExtensionFileLoader) and Path(module.__file__) == expected,
            f"Wrong extension module origin for {module.__name__}")
    return expected


def stdlib_checks():
    sample = b"Asahi629 cp314 stdlib\0" * 32
    require(zlib.decompress(zlib.compress(sample)) == sample
            and bz_decompress(bz_compress(sample)) == sample
            and zstd.decompress(zstd.compress(sample)) == sample, "Compression round trip differs")
    require(Decimal("1.25") * 4 == 5, "Decimal calculation differs")
    with sqlite3.connect(":memory:") as database:
        require(database.execute("select 6 * 7").fetchone() == (42,), "SQLite query differs")
    return ["bz2", "decimal", "sqlite3", "zlib", "zstd"]


def worker(phase, work):
    version = VERSIONS[phase]
    require(sys.version.split()[0] == version and sys.base_prefix == "/usr"
            and Path(sys.prefix) == work / "venv" and sysconfig.get_config_var("SOABI") == ABI
            and Path(sys.executable).resolve(strict=True) == INTERPRETER,
            "Unexpected installed CPython, ABI, or private venv")
    paths = artifacts(work)
    expect_elf(paths["caller"])
    compiled = load_caller(paths["caller"])
    import asahi629_probe_sentinel
    import dbus
    from dbus.mainloop.glib import DBusGMainLoop

    require(Path(asahi629_probe_sentinel.__file__) == paths["sentinel"]
            and asahi629_probe_sentinel.VALUE == "asahi629 operator-owned venv sentinel",
            "Venv sentinel source or value differs")
    require(dbus.Int32(42) == 42 and DBusGMainLoop() is not None, "D-Bus/GLib consumer differed")
    extensions = {name: extension_path(importlib.import_module(name), SITE / f"{name}.{ABI}.so")
                  for name in DBUS}
    tcl, tk_binding = None, None
    if phase == "candidate":
        import _tkinter
        import tkinter

        require(not os.environ.get("DISPLAY") and not os.environ.get("WAYLAND_DISPLAY"),
                "Headless Tcl requires no display environment")
        tk_binding = extension_path(_tkinter, DYNLOAD / f"_tkinter.{ABI}.so")
        interpreter = tkinter.Tcl()
        tcl = interpreter.eval("info patchlevel")
        require(tcl == "8.6.16" and interpreter.eval("expr {6 * 7}") == "42", "Headless Tcl result differs")
    else:
        require(not any(os.path.lexists(leaf) for leaf in TCL_LIBRARIES),
                "Baseline or restored phase still contains a candidate Tcl/Tk library")

    rows = Path("/proc/self/maps").read_text().splitlines()
    library_paths = {row.split(maxsplit=5)[5] for row in rows if "/libpython3.14.so" in row}
    require(library_paths == {str(LIBPYTHON)}, "Observed unexpected or deleted libpython mappings")
    result = {"phase": phase, "python": version, "compiled_python": compiled,
              "uid": os.getuid(), "gid": os.getgid(), "soabi": ABI, "stdlib": stdlib_checks(),
              "interpreter": mapped_elf(rows, INTERPRETER, EXECUTABLE[version]),
              "libpython": mapped_elf(rows, LIBPYTHON, LIBRARY[version]),
              "dbus": {name: mapped_elf(rows, path, DBUS[name]) for name, path in extensions.items()},
              "caller": pin(paths["caller"]), "sentinel": pin(paths["sentinel"]),
              "venv_config": pin(paths["venv_config"]), "tcl": tcl,
              "tkinter_binding": None, "tcl_libraries": {}}
    require(image_mapped(rows, paths["caller"], paths["caller"].stat()), "Historical DSO is not mapped")
    if tk_binding is not None:
        result["tkinter_binding"] = mapped_elf(rows, tk_binding, TKINTER)
        result["tcl_libraries"] = {leaf: mapped_elf(rows, Path(leaf), expected)
                                   for leaf, expected in TCL_LIBRARIES.items()}
    return result


def probe(phase, work):
    if phase == "baseline":
        make_fixture(work)
    state = work / "fixture.json"
    require(pin(state, 4096)["bytes"] <= 4096, "Unexpected fixture reference size")
    expected = json.loads(state.read_text())
    require(fixture_snapshot(work) == expected, "Historical consumer or venv sentinel changed")
    argv = [work / "venv/bin/python3", "-I", "-B", Path(__file__), phase, work, "--worker"]
    result = json.loads(run_checked(argv, work))
    require(fixture_snapshot(work) == expected, "Probe changed the historical consumer or venv sentinel")
    return result


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("phase", choices=VERSIONS)
    cli.add_argument("work", type=Path)
    cli.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    args = cli.parse_args()
    try:
        owned_work(args.work)
        result = worker(args.phase, args.work) if args.worker else probe(args.phase, args.work)
        print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    except (KeyError, OSError, ValueError, ImportError, subprocess.SubprocessError) as error:
        print(f"Python consumer HOLD: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
