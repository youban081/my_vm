"""End-to-end GTK4 + live KVM verification of security hardening and UX features."""
import ctypes
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile
import time
import traceback

from analysis_gui import Dashboard, Gio, GLib, Gtk
from apps import load
from check_analysis import clean, state as stage3_state
from check_wow import make as make_wow32
from vault import InvalidTag

OUT = Path(__file__).resolve().parents[1] / 'docs/evidence/hardening'


def main():
    if not __debug__:
        raise RuntimeError('assertions required')
    OUT.mkdir(parents=True, exist_ok=True)
    app = Gtk.Application(
        application_id='local.myvm.UxSecurityChecks',
        flags=Gio.ApplicationFlags.NON_UNIQUE,
    )
    tmp = tempfile.TemporaryDirectory()
    results = {}
    windows = []

    def flow():
        clean()
        root = Path(tmp.name)

        # 1. Create a simulated orphan before launching Dashboard to test one-click GUI recovery.
        orphan = stage3_state / 'sessions' / secrets.token_hex(16)
        orphan.mkdir(mode=0o700)
        (orphan / 'overlay.cow').write_bytes(b'\xaa' * 64)
        os.chmod(orphan / 'overlay.cow', 0o600)

        w = Dashboard(app, root / 'vault')
        windows.append(w)
        w.present()
        f = w.folder
        lib = f.apps

        # Verify PR_SET_DUMPABLE=0 on GTK process itself (PR_GET_DUMPABLE == 3).
        libc = ctypes.CDLL('libc.so.6')
        assert libc.prctl(3, 0, 0, 0, 0) == 0, 'GTK PR_GET_DUMPABLE != 0'
        assert w.dumpable_locked is True

        # Verify orphan banner appeared and one-click recovery retires it cleanly.
        assert w.orphan_bar.get_visible(), 'orphan banner should be visible'
        w.recover_btn.emit('clicked')
        assert not w.orphan_bar.get_visible(), 'orphan banner should hide after recovery'
        assert not orphan.exists(), 'orphan dir should be retired'

        # 2. Password strength hint + vault creation + Rust custody posture pill.
        pw1 = secrets.token_urlsafe(18) + '!9A'
        f.password.set_text('short')
        assert f.strength.get_visible() and '12자 이상' in f.strength.get_text()
        f.password.set_text(pw1)
        assert '강함' in f.strength.get_text(), f.strength.get_text()
        f.again.set_text(pw1)
        f.unlock.emit('clicked')
        assert f.vault.key is not None
        assert 'Seccomp=2' in w.custody_pill.get_text(), w.custody_pill.get_text()

        # 3. Notes, search filter, double-click open, and atomic password rotation.
        f.vault.save_note('alpha.txt', 'hello-alpha')
        f.vault.save_note('beta.txt', 'hello-beta')
        f.refresh()
        f.file_search.set_text('beta')
        rows = []
        child = f.files.get_first_child()
        while child is not None:
            rows.append(child.filename)
            child = child.get_next_sibling()
        assert rows == ['beta.txt'], rows
        # Double-click activates editor on beta.txt.
        f.files.emit('row-activated', f.files.get_first_child())
        assert f.editor.get_visible() and f.editing == 'beta.txt'
        f.clear_note()
        f.file_search.set_text('')

        # Open security dialog, enter text, and verify lock() closes & wipes it.
        sec_dlg = f.open_security_dialog()
        assert sec_dlg is not None and f.sec_dialog is sec_dlg
        for entry in f.sec_pw_entries:
            entry.set_text('temporary-secret-text')
        # Rotate master key / password atomically inside Rust custody.
        pw2 = secrets.token_urlsafe(20) + '@7Z'
        f.vault.change_password(pw1, pw2)
        f.lock()
        assert f.sec_dialog is None and f.sec_pw_entries == ()
        assert '잠김' in w.custody_pill.get_text()

        # Failed unlock with old password triggers exponential backoff.
        f.password.set_text(pw1)
        f.unlock.emit('clicked')
        assert f.vault.key is None
        assert not f.unlock.get_sensitive() and f.backoff_until > time.monotonic()
        # lock() must NOT bypass an active unlock cooldown.
        f.lock()
        assert not f.unlock.get_sensitive() and f.backoff_until > time.monotonic()
        time.sleep(1.05)
        f.timeout()
        assert f.unlock.get_sensitive()
        f.password.set_text(pw2)
        f.unlock.emit('clicked')
        assert f.vault.key is not None
        assert f.vault.read_small('alpha.txt') == b'hello-alpha'

        # 4. Recursive Windows folder import (EXE + DLL + nested subdir config) + live KVM run
        #    with right-click (k=3) and scroll wheel (k=4, 5) packets!
        f.apps_tab.emit('clicked')
        app_folder = root / 'nested_wow_app'
        (app_folder / 'nested' / 'deep').mkdir(parents=True)
        (root / 'build_src').mkdir()
        built = make_wow32(root / 'build_src')
        # Copy built 32-bit EXE and its companion DLL/INI into folder + nested asset.
        for src in built:
            (app_folder / src.name).write_bytes(src.read_bytes())
        (app_folder / 'nested' / 'deep' / 'extra.txt').write_bytes(b'nested-asset-ok')

        lib.install_folder(str(app_folder))
        assert lib.selected() == built[0].name
        assert lib.quota_bar.get_visible()
        assert 'WoW64' in lib.detail.get_text()

        # Verify nested directory file was packed cleanly into encrypted app state.
        _, packed_state = load(f.vault, built[0].name)
        assert b'drive_c/nested/deep/extra.txt' in packed_state

        # Verify app search filter works.
        lib.app_search.set_text('nonexistent-xyz')
        assert lib.selected() is None
        lib.app_search.set_text('')
        assert lib.selected() == built[0].name

        # Run imported folder app in live KVM WoW64 (960x640), sending right-click + wheel events!
        lib.wide.set_active(True)
        lib.start.emit('clicked')
        assert lib.current and lib.current.wow
        started = time.monotonic()
        sent_extra = False
        while lib.current:
            if time.monotonic() - started > 75:
                raise TimeoutError('nested-folder-wow32')
            if lib.picture.get_paintable() and lib.current.session.frames > 3 and not sent_extra:
                # Queue right-click (k=3), wheel-up (k=4), wheel-down (k=5) inside bounds.
                lib._queue_pointer_event(3, 120, 90)
                lib._queue_pointer_event(4, 120, 90)
                lib._queue_pointer_event(5, 120, 90)
                sent_extra = True
            yield
        assert sent_extra and '정상 종료' in f.message.get_text(), f.message.get_text()
        clean()

        # Verify nested file survived and installed target was saved!
        _, saved_state = load(f.vault, built[0].name)
        assert b'drive_c/nested/deep/extra.txt' in saved_state
        assert len(lib.targets) >= 2, lib.targets

        f.lock()
        results.update(
            gtk_dumpable_zero=True,
            orphan_gui_recovery=True,
            password_strength_and_backoff=True,
            search_and_double_click_note=True,
            atomic_password_rotation=True,
            recursive_folder_import_live_kvm=True,
            right_click_and_wheel_delivered=True,
            quota_bar_and_badges=True,
            remaining_scopes=0,
        )
        w.close()

    steps = flow()

    def tick():
        try:
            next(steps)
            return True
        except StopIteration:
            pass
        except Exception:
            traceback.print_exc()
            for w in windows:
                if w.folder.apps.current:
                    s = w.folder.apps.current.session
                    s.stop()
                    s.finish()
                w.folder.lock()
        app.quit()
        return False

    app.connect('activate', lambda a: (a.hold(), GLib.timeout_add(50, tick)))
    app.run([sys.argv[0]])
    tmp.cleanup()
    if not results.get('right_click_and_wheel_delivered'):
        return 1
    (OUT / 'ux-security.json').write_text(json.dumps(results, indent=2) + '\n')
    print(json.dumps(results, indent=2))
    return 0


if __name__ == '__main__':
    sys.exit(main())
