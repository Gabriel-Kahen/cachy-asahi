#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Prepare and commit the fixed Asahi629 inverse under one ALPM lock."""

from contextlib import contextmanager
import ctypes as C
import os
from pathlib import Path
from runpy import run_path
import stat


HERE = Path(__file__).resolve().parent
ARCH = b"aarch64"
LIBRARY = "/usr/lib/libalpm.so.16"
FLAGS = (1 << 6) | (1 << 7) | (1 << 10)  # DBONLY, NOHOOKS, NOSCRIPTLET
REQUIRED_PACKAGE_SIGNATURE = 1  # ALPM_SIG_PACKAGE, with no optional trust flags


def need(ok, message):
    if not ok:
        raise ValueError(message)


def trusted_path(path, *, directory=False):
    need(path.is_absolute() and path == path.resolve(), "Use a canonical ALPM path")
    info = path.lstat()
    right_type = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1
    need(right_type and info.st_uid == os.geteuid() and not info.st_mode & 0o022,
         "ALPM path must be owned, private to writers and ordinary: " + str(path))
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_uid, info.st_gid,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


class Node(C.Structure):
    pass


List = C.POINTER(Node)
Node._fields_ = [("data", C.c_void_p), ("prev", List), ("next", List)]


class Question(C.Structure):
    _fields_ = [("type", C.c_int), ("answer", C.c_int)]


Ask = C.CFUNCTYPE(None, C.c_void_p, C.POINTER(Question))
Log = C.CFUNCTYPE(None, C.c_void_p, C.c_int, C.c_void_p, C.c_void_p)
Event = C.CFUNCTYPE(None, C.c_void_p, C.POINTER(C.c_int))
SCRIPTLET_INFO = 17  # alpm_event_type_t on libalpm 16.0.1


class Scriptlet(C.Structure):
    _fields_ = [("type", C.c_int), ("line", C.c_char_p)]


def library():
    lib = C.CDLL(LIBRARY)
    handle, code, text = C.c_void_p, C.c_int, C.c_char_p
    signatures = {
        "alpm_version": (text, []),
        "alpm_initialize": (handle, [text, text, C.POINTER(code)]),
        "alpm_release": (code, [handle]),
        "alpm_errno": (code, [handle]),
        "alpm_strerror": (text, [code]),
        "alpm_option_set_gpgdir": (code, [handle, text]),
        "alpm_option_set_logfile": (code, [handle, text]),
        "alpm_option_add_architecture": (code, [handle, text]),
        "alpm_option_add_hookdir": (code, [handle, text]),
        "alpm_option_set_default_siglevel": (code, [handle, code]),
        "alpm_option_set_local_file_siglevel": (code, [handle, code]),
        "alpm_option_set_questioncb": (code, [handle, Ask, handle]),
        "alpm_option_set_logcb": (code, [handle, Log, handle]),
        "alpm_option_set_eventcb": (code, [handle, Event, handle]),
        "alpm_get_localdb": (handle, [handle]),
        "alpm_db_get_pkgcache": (List, [handle]),
        "alpm_pkg_get_name": (text, [handle]),
        "alpm_pkg_get_version": (text, [handle]),
        "alpm_pkg_get_arch": (text, [handle]),
        "alpm_pkg_get_reason": (code, [handle]),
        "alpm_pkg_vercmp": (code, [text, text]),
        "alpm_pkg_load": (code, [handle, text, code, code, C.POINTER(handle)]),
        "alpm_pkg_free": (code, [handle]),
        "alpm_add_pkg": (code, [handle, handle]),
        "alpm_trans_init": (code, [handle, code]),
        "alpm_trans_get_flags": (code, [handle]),
        "alpm_trans_get_add": (List, [handle]),
        "alpm_trans_get_remove": (List, [handle]),
        "alpm_trans_prepare": (code, [handle, C.POINTER(List)]),
        "alpm_trans_commit": (code, [handle, C.POINTER(List)]),
        "alpm_trans_release": (code, [handle]),
        "alpm_list_free": (None, [List]),
        "alpm_list_free_inner": (None, [List, handle]),
        "alpm_depmissing_free": (None, [handle]),
        "alpm_conflict_free": (None, [handle]),
        "alpm_fileconflict_free": (None, [handle]),
    }
    for name, (result, args) in signatures.items():
        symbol = getattr(lib, name)
        symbol.restype, symbol.argtypes = result, args
    need(lib.alpm_version().split(b".", 1)[0] == b"16", "Expected system libalpm ABI 16")
    return lib


class Session:
    def __init__(self, lib, handle, lock, scope):
        self.lib, self.handle, self.lock = lib, handle, lock
        self.lock_identity = None
        self.scope = scope
        self.state = "locked"
        self.archives = {}
        self.rejected = False
        self.scriptlet_output = bytearray()

    def reject_question(self, _context, question):
        question.contents.answer = 0
        self.rejected = True

    def check_log(self, _context, level, _message, _arguments):
        if level & 1:  # ALPM_LOG_ERROR
            self.rejected = True

    def record_event(self, _context, event):
        if event.contents.value != SCRIPTLET_INFO:
            return
        line = C.cast(event, C.POINTER(Scriptlet)).contents.line
        if line is None or len(self.scriptlet_output) + len(line) > 2 << 20:
            self.rejected = True
            return
        self.scriptlet_output.extend(line)

    def check_lock(self):
        need(self.state != "closed" and trusted_path(self.lock) == self.lock_identity,
             "Owned ALPM database lock changed")

    def check(self, status, operation):
        if status != 0:
            detail = self.lib.alpm_strerror(self.lib.alpm_errno(self.handle)).decode()
            raise ValueError(f"{operation}: {detail}")

    def transaction_call(self, method, operation):
        details = List()
        try:
            self.check(method(self.handle, C.byref(details)), operation)
        finally:
            if details:
                # ALPM 16 reports these three structured diagnostics; the package
                # invalid-archive and invalid-architecture diagnostics are strings.
                err = self.lib.alpm_errno(self.handle)
                free_items = {45: self.lib.alpm_depmissing_free, 46: self.lib.alpm_conflict_free,
                              47: self.lib.alpm_fileconflict_free}.get(err)
                if err in (35, 36, 37, 38, 42):
                    free_items = C.CDLL(None).free
                if free_items is not None:
                    self.lib.alpm_list_free_inner(details, C.cast(free_items, C.c_void_p))
                self.lib.alpm_list_free(details)
        need(not self.rejected, operation + ": ALPM reported an error or asked a question")

    def package_rows(self, node, maximum):
        versions, reasons = {}, {}
        while node:
            need(len(versions) < maximum and node.contents.data, "ALPM package list exceeds its bound")
            package = node.contents.data
            name = self.lib.alpm_pkg_get_name(package).decode("ascii")
            version = self.lib.alpm_pkg_get_version(package).decode("ascii")
            reason = self.lib.alpm_pkg_get_reason(package)
            need(name and version and name not in versions and reason in (0, 1),
                 "Invalid or duplicate ALPM package record")
            versions[name], reasons[name] = version, reason
            node = node.contents.next
        return versions, reasons

    def inventory(self):
        self.check_lock()
        local = self.lib.alpm_get_localdb(self.handle)
        need(local, "Expected an existing local ALPM database")
        versions, reasons = self.package_rows(self.lib.alpm_db_get_pkgcache(local), 633)
        need(len(versions) == 633, "Expected the exact 633-record inverse scope")
        return versions, reasons

    def add_archive(self, name, version, path):
        signature = path.with_name(path.name + ".sig")
        paths = (path, signature)
        expected = {file: trusted_path(file) for file in paths}
        package = C.c_void_p()
        self.check(self.lib.alpm_pkg_load(self.handle, os.fsencode(path), 1,
                                         REQUIRED_PACKAGE_SIGNATURE, C.byref(package)),
                   "Load required-signed ALPM package")
        need(package, "ALPM returned an empty package")
        owned = False
        try:
            need(self.lib.alpm_pkg_get_name(package) == name.encode()
                 and self.lib.alpm_pkg_get_version(package) == version.encode()
                 and self.lib.alpm_pkg_get_arch(package) == ARCH,
                 "Loaded package identity or architecture differs")
            need(all(trusted_path(file) == pin for file, pin in expected.items()), "Loaded package files changed")
            self.check(self.lib.alpm_add_pkg(self.handle, package), "Add selected package")
            owned = True
            self.archives.update(expected)
        finally:
            if not owned:
                self.lib.alpm_pkg_free(package)

    def prepare(self, archives):
        self.check_lock()
        need(self.state == "locked", "ALPM inverse can only be prepared once")
        self.state = "preparing"
        need(type(archives) is dict and archives.keys() == self.scope.keys(),
             "Expected the exact three inverse targets")
        installed, _ = self.inventory()
        wanted = {}
        for name, (version, path) in sorted(archives.items()):
            predecessor, candidate = self.scope[name]
            need(version == predecessor and installed.get(name) == candidate
                 and self.lib.alpm_pkg_vercmp(version.encode(), candidate.encode()) < 0,
                 "Expected the exact descending Asahi629 versions")
            self.add_archive(name, version, path)
            wanted[name] = version
        self.transaction_call(self.lib.alpm_trans_prepare, "Prepare signed ALPM inverse")
        added, _ = self.package_rows(self.lib.alpm_trans_get_add(self.handle), len(wanted))
        need(added == wanted and not self.lib.alpm_trans_get_remove(self.handle),
             "Prepared ALPM transaction differs from the explicit inverse")
        self.state = "prepared"

    def commit(self):
        self.check_lock()
        need(self.state == "prepared", "Commit requires the prepared ALPM inverse exactly once")
        need(all(trusted_path(file) == pin for file, pin in self.archives.items()),
             "Prepared ALPM package files changed before commit")
        self.state = "commit-started"
        self.transaction_call(self.lib.alpm_trans_commit, "Commit signed ALPM inverse")
        self.state = "committed"


@contextmanager
def locked(root: Path, trust: Path, log: Path, *, payload_scope=None):
    """Use one real ALPM lock for candidate observation, prepare, commit and readback."""
    need(os.getuid() == os.geteuid() == 0 and root != Path("/"), "Expected owned disposable root")
    db = root / "var/lib/pacman"
    for path in (root, db, db / "local", trust, log.parent):
        trusted_path(path, directory=True)
    if log.exists() or log.is_symlink():
        trusted_path(log)
    if payload_scope is None:
        scope = run_path(str(HERE.parent / "install/asahi629_trial/operands.py"))["REVERSED"]
        flags = FLAGS
    else:
        need(root == Path("/trial-scratch") and root.is_mount()
             and root.stat().st_dev != Path("/").stat().st_dev and os.uname().machine == "aarch64"
             and os.sysconf("SC_PAGE_SIZE") == 16384 and set(os.listdir("/sys/class/net")) == {"lo"}
             and set(payload_scope) == {"networkmanager", "perl", "python"},
             "Payload inverse requires the owned offline 16 KiB guest target")
        scope, flags = payload_scope, 0
    lib = library()
    if payload_scope is not None:
        need(lib.alpm_version() == b"16.0.1", "Expected exact payload observer libalpm ABI")
    error = C.c_int()
    handle = lib.alpm_initialize(os.fsencode(root), os.fsencode(db), C.byref(error))
    need(handle, "Initialize private libalpm: " + lib.alpm_strerror(error.value).decode())
    lock = db / "db.lck"
    session = Session(lib, handle, lock, scope)
    started = False
    try:
        for method, value in ((lib.alpm_option_set_gpgdir, os.fsencode(trust)),
                              (lib.alpm_option_set_logfile, os.fsencode(log)),
                              (lib.alpm_option_add_architecture, ARCH),
                              (lib.alpm_option_set_local_file_siglevel, REQUIRED_PACKAGE_SIGNATURE)):
            session.check(method(handle, value), "Configure fixed ALPM inverse")
        if payload_scope is not None:
            hooks = root / "etc/pacman.d/hooks"
            if hooks.exists() or hooks.is_symlink():
                trusted_path(hooks, directory=True)
            session.question_callback = Ask(session.reject_question)
            session.log_callback = Log(session.check_log)
            session.event_callback = Event(session.record_event)
            for method, value in ((lib.alpm_option_add_hookdir, os.fsencode(hooks)),
                                  (lib.alpm_option_set_default_siglevel, REQUIRED_PACKAGE_SIGNATURE)):
                session.check(method(handle, value), "Configure payload ALPM inverse")
            session.check(lib.alpm_option_set_questioncb(handle, session.question_callback, None),
                          "Refuse ALPM payload questions")
            session.check(lib.alpm_option_set_logcb(handle, session.log_callback, None), "Capture ALPM payload errors")
            session.check(lib.alpm_option_set_eventcb(handle, session.event_callback, None),
                          "Capture bounded ALPM scriptlet output")
        session.check(lib.alpm_trans_init(handle, flags), "Acquire ALPM database lock")
        started = True
        session.lock_identity = trusted_path(lock)
        need(lib.alpm_trans_get_flags(handle) == flags, "Unexpected ALPM transaction flags")
        yield session
    finally:
        try:
            if started:
                session.check_lock()
                session.check(lib.alpm_trans_release(handle), "Release ALPM database lock")
                started = False
        finally:
            session.state = "closed"
            # The library must not unlink a replacement lock during cleanup.
            if not started:
                need(lib.alpm_release(handle) == 0, "Release private libalpm handle")
