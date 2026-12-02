# SPDX-License-Identifier: MIT
"""Render the signed add-on owner from the exact retained attempt-08 guard."""

import ast
import hashlib
from pathlib import Path


TEMPLATE_BYTES = 26801
TEMPLATE_SHA256 = "ac1b7f932c8a822352d8b5ab1330f97de1a4398dc4e9a62821590b6101cf9b0f"
OWNER_SECONDS = 2400

NAMES = '''def names(case, nonce):
    need(case in CASES and type(nonce) is str and re.fullmatch(r"[0-9a-f]{32}", nonce),
         "Expected a live Asahi629 add-on owner and exact nonce")
    tail = f"asahi629-addons-live-{nonce}"
    return f"caa-{tail}", f"cachy-{tail}.scope"'''

VERIFY = '''def verify_qemu(expected, nonce):
    return H["guard_qemu"](expected, nonce)'''

INVOCATION = '''def args_and_roles(value, work):
    names(value["case"], value["nonce"])
    args, roles = H["guard_invocation"](value, work)
    verify_qemu(value["expected_qemu"], value["nonce"])
    return args, roles


def create_command(name, labels, roles, args, cidfile):
    command = L["create_args"](name, labels, roles, args, cidfile)
    entrypoint = command.index("--entrypoint")
    options = command[:entrypoint]
    need(command[entrypoint:entrypoint + 2] == ["--entrypoint", "/usr/bin/python3"]
         and not any(arg in ("--ipc", "--cgroupns") or arg.startswith(("--ipc=", "--cgroupns="))
                     for arg in options)
         and not any(arg.split("=", 1)[0] == "CACHY_ASAHI629_ADDON_ACTOR" for arg in options),
         "Inherited actor command changed the add-on confinement seam")
    return options + ["--env", "CACHY_ASAHI629_ADDON_ACTOR=1", "--ipc=private", "--cgroupns=private"] + command[entrypoint:]


def inspect_owned(raw, cid, name, labels, roles, args):
    state = L["owned_container"](raw, cid, name, labels, roles, args)
    row = json.loads(raw)[0]
    configured = [arg for arg in row["Config"]["Env"]
                  if arg.split("=", 1)[0] == "CACHY_ASAHI629_ADDON_ACTOR"]
    host = row["HostConfig"]
    need(configured == ["CACHY_ASAHI629_ADDON_ACTOR=1"]
         and host.get("IpcMode") == host.get("CgroupnsMode") == "private",
         "Exact add-on actor environment and private namespaces required")
    return state'''

RAW_LIVE = '''def raw_live(work, expected, nonce, terminal, scoped):
    return H["guard_raw_live"](work, expected, nonce, terminal, scoped)'''

DIGEST = '''def argv_digest(argv):
    return hashlib.sha256(json.dumps(argv, ensure_ascii=True, separators=(",", ":")).encode()).hexdigest()'''


def once(source, old, new):
    if source.count(old) != 1:
        raise ValueError("Expected one reviewed owner substitution seam")
    return source.replace(old, new, 1)


def replace_functions(source, bodies):
    lines = source.splitlines(keepends=True)
    nodes = {node.name: node for node in ast.parse(source).body if isinstance(node, ast.FunctionDef)}
    for name in sorted(bodies, key=lambda item: nodes[item].lineno, reverse=True):
        node = nodes[name]
        lines[node.lineno - 1:node.end_lineno] = [bodies[name] + "\n"] if bodies[name] else []
    return "".join(lines)


def render(raw: bytes, source_root: Path) -> bytes:
    """Return compiled source bytes for the exact template and absolute source root."""
    if type(raw) is not bytes or len(raw) != TEMPLATE_BYTES or hashlib.sha256(raw).hexdigest() != TEMPLATE_SHA256:
        raise ValueError("Retained attempt-08 owner template bytes differ")
    if not isinstance(source_root, Path) or not source_root.is_absolute() or ".." in source_root.parts:
        raise ValueError("Expected an absolute canonical add-on source root")
    source = raw.decode("utf-8")
    begin = source.index('SOURCE_NAME = os.environ.get("CACHY_SCREENCAST_SOURCE"')
    end = source.index('C, M, need = L["C"], L["M"], L["need"]')
    source = source[:begin] + f'''SOURCE = Path({str(source_root)!r})
if SOURCE.resolve(strict=True) != SOURCE or not SOURCE.is_dir():
    raise ValueError("Add-on source must be the canonical selected directory")
H = run_path(str(SOURCE / "scripts/install/asahi629_addon/host_owner.py"))
L = H["launch_helpers"]()
''' + source[end:]
    source = replace_functions(source, {
        "pin_is_valid": DIGEST,
        "names": NAMES,
        "verify_qemu": VERIFY,
        "args_and_roles": INVOCATION,
        "raw_live": RAW_LIVE,
    })
    seams = (
        ('"""Own one guarded ScreenCast actor inside an exact user scope."""',
         '"""Own one guarded Asahi629 add-on actor inside an exact user scope."""'),
        ("import json\n", "import hashlib\nimport json\n"),
        ('CASES = ("cold", "warm", "live")\n', f'CASES = ("live",)\nOWNER_SECONDS = {OWNER_SECONDS}\n'),
        ("RESULT_SIZE = 64 << 20\n", ""),
        ('ASAHI_PASS = "PASS_DISPOSABLE_ASAHI_629_THREE_VERSION_REVERSE"\n', ""),
        ('PIN_KEYS = {"bytes", "sha256"}\n', ""),
        ('HOLD = "HOLD_SCREENCAST_OWNER"', 'HOLD = "HOLD_ASAHI629_ADDON_OWNER"'),
        ('"Exact scoped ScreenCast owner required"', '"Exact scoped Asahi629 add-on owner required"'),
        ('"Expected fresh ScreenCast actor output"', '"Expected fresh Asahi629 add-on actor output"'),
        ('"org.cachy-asahi.qt629.phase": "screencast-" + case',
         '"org.cachy-asahi.asahi629-addon.phase": case'),
        ('    command = L["create_args"](name, labels, roles, args, cidfile)\n    put(work / "actor-create.json", command)',
         '    command = create_command(name, labels, roles, args, cidfile)\n    put(work / "actor-create.json", command)'),
        ('''        return L["owned_container"](docker.call("container", "inspect", value, timeout=timeout), value, name, labels,
                                    roles, args)''',
         '''        return inspect_owned(docker.call("container", "inspect", value, timeout=timeout), value, name, labels,
                             roles, args)'''),
        ('deadline = entered + (1500 if case == "live" else 420)', 'deadline = entered + min(OWNER_SECONDS, H["slot_remaining"](work))'),
        ('outer_deadline = time.monotonic() + (1500 if case == "live" else 420)',
         'outer_deadline = time.monotonic() + min(OWNER_SECONDS, H["slot_remaining"](work))'),
        ('env=os.environ | {"CACHY_SCREENCAST_SOURCE": SOURCE.name}', 'env=os.environ'),
        ('''        if case == "live":
            report["raw"], report["actor_report"], report["qemu"] = raw_live(work, expected_qemu, nonce, report, inner)
            report["status"] = "PASS_SCREENCAST_OWNED_ACTOR"
        else:
            need(not (work / "actor/qt629/qemu.json").exists() and not (work / "LIVE-QEMU-ARGV.json").exists(),
                 "Denial replay unexpectedly produced QEMU evidence")
            report["status"] = "PASS_SCREENCAST_PREBOOT_NO_GUEST"''',
         '''        report["raw"], report["actor_report"], report["qemu"] = raw_live(work, expected_qemu, nonce, report, inner)
        report["status"] = "PASS_ASAHI629_ADDON_OWNED_ACTOR"'''),
    )
    for old, new in seams:
        source = once(source, old, new)
    old = 'CAPSULE["argv_digest"]('
    if source.count(old) != 2:
        raise ValueError("Expected exact original QEMU digest call sites")
    output = source.replace(old, "argv_digest(").encode("utf-8")
    compile(output, "<guarded Asahi629 add-on owner>", "exec", dont_inherit=True)
    return output
