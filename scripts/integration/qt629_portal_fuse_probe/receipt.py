# SPDX-License-Identifier: MIT
"""Validate the bounded Documents-only commissioning receipt."""

import re


KIND = "qt629-r132-documents-v1"
LEAF = "documents-portal.json"
LIMIT = 4096


def fields(value, names, label):
    if type(value) is not dict or value.keys() != set(names.split()):
        raise ValueError("Unexpected Documents receipt fields: " + label)
    return value


def integer(value, *, minimum=1, maximum=(1 << 64) - 1):
    return type(value) is int and minimum <= value <= maximum


def matches(value, pattern):
    return type(value) is str and re.fullmatch(pattern, value) is not None


def require(ok, label):
    if not ok:
        raise ValueError("Unexpected Documents receipt " + label)


def validate(value, nonce):
    receipt = fields(value, "kind status nonce fuse parent_mount_namespace mount_namespace "
                     "helper_capability_bound staging_retired retirement screencast physical_m2", "commission")
    namespace = receipt["mount_namespace"]
    parent = receipt["parent_mount_namespace"]
    require(matches(nonce, r"[0-9a-f]{32}") and receipt["nonce"] == nonce and receipt["kind"] == KIND
            and receipt["status"] == "PASS_DOCUMENTS_FUSE_COMMISSIONING"
            and receipt["screencast"] == receipt["physical_m2"] == "NOT RUN", "scope")
    require(integer(namespace) and integer(parent) and namespace != parent
            and receipt["helper_capability_bound"] == "0x200084" and receipt["staging_retired"] is True,
            "namespace and authority")
    require(receipt["fuse"] == {"device": "10:229", "device_filesystem": "devtmpfs",
                                "kernel_filesystem": "fuse"}, "kernel FUSE device")
    retired = fields(receipt["retirement"], "readiness helper documents_exit mount_absent_twice", "retirement")
    require(integer(retired["documents_exit"], minimum=0, maximum=0)
            and retired["mount_absent_twice"] is True, "Documents retirement")
    helper = fields(retired["helper"], "pid start_ticks adopted exit", "helper")
    require(helper["adopted"] is True and integer(helper["exit"], minimum=0, maximum=0),
            "natural helper retirement")
    ready = fields(retired["readiness"], "status nonce documents mount retirement screencast physical_m2", "readiness")
    require(ready["status"] == "PASS_DOCUMENTS_FUSE_READINESS_ONLY" and ready["nonce"] == nonce
            and ready["retirement"] == ready["screencast"] == ready["physical_m2"] == "NOT RUN", "readiness scope")
    documents = fields(ready["documents"], "pid supervisor_pid start_ticks mount_namespace owner", "Documents process")
    pids = (documents["pid"], documents["supervisor_pid"], helper["pid"])
    require(all(integer(pid, minimum=2, maximum=(1 << 31) - 1) for pid in pids) and len(set(pids)) == 3
            and integer(documents["start_ticks"]) and integer(helper["start_ticks"])
            and documents["start_ticks"] <= helper["start_ticks"]
            and integer(documents["mount_namespace"]) and documents["mount_namespace"] == namespace
            and matches(documents["owner"], r":[0-9]{1,10}\.[0-9]{1,10}"), "bound process identities")
    mount = fields(ready["mount"], "id device point filesystem", "mount")
    require(integer(mount["id"]) and matches(mount["device"], r"[0-9]+:[0-9]+")
            and matches(mount["point"], r"/tmp/qtc-[a-z0-9_]{8}/doc")
            and mount["filesystem"] == "fuse.portal", "private mounted filesystem")
    return receipt
