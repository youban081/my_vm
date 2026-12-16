"""Drive real GTK controls with a 32-bit PE32 WoW64 app and a temporary encrypted vault."""
from pathlib import Path
import json
import secrets
import sys
import tempfile
import time
import traceback

from analysis_gui import Dashboard, Gio, GLib, Gtk
from apps import load
from check_analysis import clean
from check_wow import OUT, TARGET, make


def main():
    if not __debug__:
        raise RuntimeError('assertions required')
    app = Gtk.Application(
        application_id='local.myvm.OfflineWowChecks',
        flags=Gio.ApplicationFlags.NON_UNIQUE,
    )
    tmp = tempfile.TemporaryDirectory()
    results = {}
    windows = []

    def flow():
        clean()
        root = Path(tmp.name)
        files = make(root)
        exe = files[0]
        w = Dashboard(app, root / 'folder')
        windows.append(w)
        w.present()
        f = w.folder
        lib = f.apps
        pw = secrets.token_urlsafe(20)
        f.password.set_text(pw)
        f.again.set_text(pw)
        f.unlock.emit('clicked')
        f.apps_tab.emit('clicked')

        lib.install_portable(files)
        assert lib.selected() == exe.name
        assert lib.targets == ['']
        assert lib.wide.get_visible()
        assert not lib.large.get_visible()  # WIN2 already uses WoW64/64 MiB.
        assert 'Windows x86 · WoW64' in lib.detail.get_text(), lib.detail.get_text()
        assert '/ 64 MiB' in lib.detail.get_text(), lib.detail.get_text()

        # 1. Run 32-bit portable installer in 960x640 mode.
        lib.wide.set_active(True)
        lib.start.emit('clicked')
        assert lib.current and lib.current.wine and lib.current.wow
        started = time.monotonic()
        while lib.current:
            if time.monotonic() - started > 75:
                raise TimeoutError('wow32-install')
            yield
        assert '정상 종료' in f.message.get_text(), f.message.get_text()
        clean()

        # Lock, unlock, and verify installed 32-bit target appears in selector.
        f.lock()
        assert not lib.targets and lib.frame_hash is None
        f.password.set_text(pw)
        f.unlock.emit('clicked')
        f.apps_tab.emit('clicked')
        assert lib.selected() == exe.name
        assert lib.targets == ['', TARGET], lib.targets

        # 2. Launch installed 32-bit GUI EXE, click its rendered window, and verify save.
        lib.programs.set_selected(1)
        lib.start.emit('clicked')
        assert lib.current and lib.current.wine and lib.current.wow
        started = time.monotonic()
        clicked = False
        while lib.current:
            if time.monotonic() - started > 75:
                raise TimeoutError('wow32-gui')
            tex = lib.picture.get_paintable()
            if tex and lib.current.session.frames > 4 and not clicked:
                import cairo
                import io
                png = tex.save_to_png_bytes().get_data()
                surface = cairo.ImageSurface.create_from_png(io.BytesIO(png))
                buf = bytes(surface.get_data())
                idx = (160 * 480 + 240) * 4
                b, g, r = buf[idx], buf[idx + 1], buf[idx + 2]
                if b > 150 and r < 100:
                    (OUT / 'wow32-gui.png').write_bytes(png)
                    width, height = lib.picture.get_width(), lib.picture.get_height()
                    scale = min(width / 480, height / 320)
                    lib.gesture.emit(
                        'pressed', 1,
                        (width - 480 * scale) / 2 + 240 * scale,
                        (height - 320 * scale) / 2 + 160 * scale,
                    )
                    clicked = True
            yield
        assert clicked and '정상 종료' in f.message.get_text(), f.message.get_text()
        clean()

        f.lock()
        f.password.set_text(pw)
        f.unlock.emit('clicked')
        f.apps_tab.emit('clicked')
        assert 'Program Files (x86)/포켓32/config32.dat'.encode() in load(f.vault, exe.name)[1]

        # 3. Lock during active 32-bit GUI session clears screen & targets.
        lib.programs.set_selected(1)
        lib.start.emit('clicked')
        started = time.monotonic()
        locked = False
        while lib.current:
            if time.monotonic() - started > 75:
                raise TimeoutError('wow32-lock')
            if lib.picture.get_paintable() and lib.current.session.frames > 2 and not locked:
                f.lock()
                assert not lib.picture.get_paintable() and not lib.targets
                locked = True
            yield
        assert locked and f.vault.key is None
        clean()

        results.update(
            wow32_portable_import=True,
            wow32_detail_badge=True,
            wow32_installed_selector=True,
            wow32_gtk_click=True,
            wow32_encrypted_reopen=True,
            wow32_lock_cleared_screen=True,
            remaining_scopes=0,
            gtk_peak_rss_kib=next(
                int(line.split()[1])
                for line in Path('/proc/self/status').read_text().splitlines()
                if line.startswith('VmHWM:')
            ),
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
    if not results.get('wow32_lock_cleared_screen'):
        return 1
    (OUT / 'gtk.json').write_text(json.dumps(results, indent=2) + '\n')
    print(json.dumps(results, indent=2))
    return 0


if __name__ == '__main__':
    sys.exit(main())
