# SPDX-License-Identifier: MIT
"""Drive the installed application from the accessibility tree of a private display."""
import ctypes as C
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import time

import gi
gi.require_version('Atspi', '2.0')
from gi.repository import Atspi, GLib

APP = 'io.github.GabrielKahen.CachyAsahiFirstLogin'
TITLE = 'Set up your Cachy-Asahi settings'
PREFIX = Path('/payload/usr')
HOME = Path.home()
FISH = Path(os.environ['XDG_CONFIG_HOME']) / 'fish/config.fish'
ZSH = Path(os.environ['ZDOTDIR']) / '.zshrc'
STATE = Path(os.environ['XDG_STATE_HOME']) / 'cachy-asahi/setup'
JOURNAL = STATE / 'journal.json'


def tree(node):
    yield node
    for index in range(node.get_child_count()):
        child = node.get_child_at_index(index)
        if child is not None:
            yield from tree(child)


def find(label, role=None):
    for item in tree(Atspi.get_desktop(0)):
        if item.get_name() == label and (role is None or item.get_role() == role):
            return item
    return None


def wait(description, condition):
    end = time.monotonic() + 8
    last_error = None
    while time.monotonic() < end:
        try:
            result = condition()
            if result:
                return result
        except GLib.Error as error:
            last_error = error
        time.sleep(0.05)
    names = [(node.get_role_name(), node.get_name()) for node in tree(Atspi.get_desktop(0))]
    raise AssertionError(f'{description} timed out; last error={last_error}; accessibility tree={names}')


def enabled(label):
    item = find(label)
    return item is not None and item.get_state_set().contains(Atspi.StateType.SENSITIVE)


def activate(label):
    item = wait(f'enabled {label}', lambda: find(label) if enabled(label) else None)
    bounds = item.get_component_iface().get_extents(Atspi.CoordType.WINDOW)
    assert bounds.width > 0 and bounds.height > 0, (label, item.get_role_name())
    subprocess.run(['/usr/bin/xdotool', 'mousemove', '--window', window_id(),
                    str(bounds.x + bounds.width // 2), str(bounds.y + bounds.height // 2),
                    'click', '1'], check=True, timeout=3)


def window_id():
    xid, = subprocess.check_output(['/usr/bin/xdotool', 'search', '--onlyvisible',
                                   '--name', '^' + TITLE + '$'], text=True, timeout=3).splitlines()
    return xid


def close(pid):
    # Xvfb has no window manager to forward an EWMH close request.
    # Send the GTK client the same ICCCM WM_DELETE_WINDOW message directly.
    class ClientMessage(C.Structure):
        _fields_ = [('type', C.c_int), ('serial', C.c_ulong), ('send_event', C.c_int),
                    ('display', C.c_void_p), ('window', C.c_ulong), ('message_type', C.c_ulong),
                    ('format', C.c_int), ('data', C.c_long * 5)]

    class Event(C.Union):
        _fields_ = [('client', ClientMessage), ('padding', C.c_long * 24)]

    x11 = C.CDLL('libX11.so.6')
    x11.XOpenDisplay.argtypes, x11.XOpenDisplay.restype = [C.c_char_p], C.c_void_p
    x11.XInternAtom.argtypes, x11.XInternAtom.restype = [C.c_void_p, C.c_char_p, C.c_int], C.c_ulong
    x11.XSendEvent.argtypes = [C.c_void_p, C.c_ulong, C.c_int, C.c_long, C.POINTER(Event)]
    x11.XCloseDisplay.argtypes = [C.c_void_p]
    display = x11.XOpenDisplay(None)
    assert display
    try:
        xid = int(window_id())
        protocols = x11.XInternAtom(display, b'WM_PROTOCOLS', 1)
        delete = x11.XInternAtom(display, b'WM_DELETE_WINDOW', 1)
        assert protocols and delete
        event = Event(client=ClientMessage(33, 0, 0, display, xid, protocols, 32, (C.c_long * 5)(delete)))
        assert x11.XSendEvent(display, xid, 0, 0, C.byref(event))
    finally:
        x11.XCloseDisplay(display)
    wait('application exits', lambda: not Path(f'/proc/{pid}').exists())


def window():
    return find(TITLE, Atspi.Role.FRAME)


def launch():
    subprocess.run(['/usr/bin/gtk-launch', APP], check=True, timeout=10)
    frame = wait('First Login desktop entry window', window)
    pid = frame.get_process_id()
    cmdline = Path(f'/proc/{pid}/cmdline').read_bytes().split(b'\0')
    assert str(PREFIX / 'bin/cachy-asahi-first-login-ui').encode() in cmdline, cmdline
    return pid


def snapshot():
    return {str(path.relative_to(HOME)): path.read_bytes() for path in HOME.rglob('*') if path.is_file()}


def status(label):
    wait(label, lambda: find(label, Atspi.Role.LABEL))


def fresh_shells(managed):
    for name, has_feature, lacks_feature in (
        ('fish', 'functions -q caa_ll', 'not functions -q caa_ll'),
        ('zsh', '(( $+functions[compdef] ))', '(( ! $+functions[compdef] ))'),
    ):
        subprocess.run([f'/usr/bin/{name}', '-ic', has_feature if managed else lacks_feature],
                       check=True, timeout=8)


def interrupt_setup():
    # Reproduce interruption just after Setup8 publishes the Fish configuration.
    # The actual installed implementation writes the journal and pre/post-images.
    spec = importlib.util.spec_from_file_location('setup8', PREFIX / 'lib/cachy-asahi/setup8/setup.py')
    setup = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(setup)
    engine = setup.Setup(HOME, PREFIX / 'share/cachy-asahi', FISH.parents[1].relative_to(HOME),
                         ZSH.parent.relative_to(HOME), STATE.relative_to(HOME))

    class Interrupted(BaseException):
        pass

    atomic = engine.fs.atomic

    def interrupt(path, *args, **kwargs):
        result = atomic(path, *args, **kwargs)
        if path == engine.targets['fish']:
            raise Interrupted
        return result

    engine.fs.atomic = interrupt
    try:
        engine.run('activate', ('fish', 'zsh'), True)
    except Interrupted:
        assert FISH.is_file() and JOURNAL.is_file()
    else:
        raise AssertionError('Setup8 did not reach the interruption point')
    finally:
        engine.close()


def main():
    assert os.geteuid() != 0 and __debug__
    assert Atspi.init() == 0
    ZSH.parent.mkdir()
    original = b'# Existing user-owned Zsh settings\n'
    ZSH.write_bytes(original)
    before = snapshot()
    pid = launch()
    status('Choose the settings you want to preview.')
    assert snapshot() == before and not enabled('Apply settings')
    assert not enabled('Hyprland configuration copy')
    activate('Fish shell settings')
    activate('Zsh shell settings')
    activate('Preview settings')
    wait('apply enabled after preview', lambda: enabled('Apply settings'))
    assert snapshot() == before
    activate('Apply settings')
    status('Settings applied. Open a fresh shell to use your shell settings.')
    assert ZSH.read_bytes().startswith(original) and FISH.is_file()
    assert not JOURNAL.exists()
    fresh_shells(managed=True)

    edited = b'# Added outside the managed block\n'
    ZSH.write_bytes(ZSH.read_bytes() + edited)
    before_remove = snapshot()
    activate('Preview removal')
    wait('removal enabled after preview', lambda: enabled('Remove reviewed settings'))
    assert snapshot() == before_remove
    activate('Remove reviewed settings')
    status('Managed settings removed. Open fresh shells; already-running sessions keep their settings.')
    assert not FISH.exists() and ZSH.read_bytes() == original + edited
    fresh_shells(managed=False)

    close(pid)
    interrupt_setup()
    assert ZSH.read_bytes() == original + edited
    pending = snapshot()
    pid = launch()
    status('An interrupted configuration change needs attention.')
    assert not enabled('Preview settings') and not enabled('Resume pending recovery')
    activate('Preview pending recovery')
    wait('resume enabled after preview', lambda: enabled('Resume pending recovery'))
    assert snapshot() == pending
    activate('Resume pending recovery')
    status('Pending recovery completed. Inspect again before choosing new settings.')
    assert not JOURNAL.exists() and not enabled('Resume pending recovery')
    assert ZSH.read_bytes().startswith(original + edited)
    fresh_shells(managed=True)
    close(pid)
    Path('/journey/result.json').write_text(json.dumps({'status': 'PASS', 'display': 'private Xvfb, Cairo, separate D-Bus and AT-SPI',
                      'checks': ['desktop entry launches mapped application as ordinary user',
                                 'inspection and previews leave private configuration unchanged',
                                 'GTK activation reaches fresh Fish and Zsh processes',
                                 'GTK removal preserves user edits and fresh shells lose managed settings',
                                 'relaunch and explicit GTK recovery complete a real Setup8 journal',
                                 'both application instances exit after closing the window',
                                 'Hyprland unavailable when its template is absent']}))


if __name__ == '__main__':
    main()
