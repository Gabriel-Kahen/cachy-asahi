# SPDX-License-Identifier: MIT
"""Keep prepare, commit, inverse, and verified restoration distinct."""

import ctypes as ct
from contextlib import contextmanager


@contextmanager
def opened(A, keyring, log):
    alpm = A.Alpm(keyring, log)
    try:
        yield alpm
    finally:
        alpm.close()


def prepare(A, alpm, before, previous, add, remove, paths):
    """Queue only the finite archive set and explicit same-transaction removals."""
    A.need(alpm.inventory() == before and alpm.reasons(previous) == dict.fromkeys(previous, 1),
           "Exact locked interpreter versions and reasons required")
    library = ct.CDLL("/usr/lib/libalpm.so.16")
    remove_pkg = library.alpm_remove_pkg
    remove_pkg.argtypes, remove_pkg.restype = (ct.c_void_p, ct.c_void_p), ct.c_int
    db = alpm._get_localdb(alpm.handle)
    for name, version in remove.items():
        package = alpm._db_get_pkg(db, name.encode("ascii"))
        A.need(package and alpm.identity(package) == (name, version), "Wrong explicit removal: " + name)
        alpm.ok(remove_pkg(alpm.handle, package), "queue exact removal " + name)
    for name, version in add.items():
        alpm.load(paths[name], name, version, enqueue=True)
    details = A.List()
    alpm.ok(alpm._trans_prepare(alpm.handle, ct.byref(details)), "prepare interpreter transaction")
    record = dict(add=alpm.rows(alpm._trans_get_add(alpm.handle)), remove=alpm.rows(alpm._trans_get_remove(alpm.handle)))
    A.need(record == dict(add=add, remove=remove) and not alpm.errors and not details,
           "Prepared transaction contains unselected operands")
    return record


def apply(A, keyring, log, before, previous, add, remove, paths, mark_commit):
    questions = []

    @A.Ask
    def refuse(_context, question):
        questions.append(question.contents.type)
        question.contents.answer = 0

    with opened(A, keyring, log) as alpm:
        alpm.ok(alpm._option_set_questioncb(alpm.handle, refuse, None), "deny ALPM selection questions")
        alpm.ok(alpm._trans_init(alpm.handle, A.AS_DEPS), "lock interpreter transaction")
        try:
            record = prepare(A, alpm, before, previous, add, remove, paths)
            A.need(not questions, "ALPM asked an unselected question")
            mark_commit(record | {"questions": []})
            alpm.commit()
            A.need(not questions and not alpm.errors, "ALPM commit reported errors or unselected questions")
        finally:
            alpm.ok(alpm._trans_release(alpm.handle), "release interpreter transaction")


def run_lane(I, lane, observe, probe, swap, read_log, report):
    """Attempt inverse after an observed candidate even when its probe fails."""
    state = "baseline"
    phase = "baseline"
    report.update(phases={}, transactions={}, log="")

    def mark_commit(label, record):
        nonlocal state, phase
        report["transactions"][label] = record
        state, phase = "ambiguous", label + "-commit"

    def change(label, required, success):
        nonlocal state, phase
        phase = label + "-prepare"
        if state != required:
            raise ValueError("Wrong known state before " + label)
        swap(label, lambda record: mark_commit(label, record))
        state = success

    def checkpoint(label):
        nonlocal phase
        phase = label + "-inventory"
        report["phases"][label] = observe(label)
        phase = label + "-probe"
        report["phases"][label]["probe"] = probe(label)

    def failed(error):
        return dict(phase=phase, state=state, detail=str(error)[:640])

    try:
        checkpoint("baseline")
        change("forward", "baseline", "candidate")
        try:
            checkpoint("candidate")
        except Exception as error:
            report["failure"] = failed(error)
        # The inverse itself checks the exact locked candidate inventory and reasons
        # before entering ALPM commit, including after an incomplete candidate probe.
        change("inverse", "candidate", "restored")
        checkpoint("restored")
    except Exception as error:
        issue = failed(error)
        if "failure" in report:
            report["restoration_failure"] = issue
        else:
            report["failure"] = issue
    finally:
        try:
            report["log"] = read_log()
        except Exception as error:
            report["log_failure"] = str(error)[:640]
    return state == "restored" and not set(report) & {"failure", "restoration_failure", "log_failure"}
