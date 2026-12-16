"""Exercise the real GTK controls and KVM, one session at a time."""
from pathlib import Path
import json
import resource
import sys
import tempfile
import traceback
from analysis_gui import Dashboard, Gtk, Gio, GLib, Gdk
from analysis import ROOT

app = Gtk.Application(application_id='local.myvm.AnalysisChecks', flags=Gio.ApplicationFlags.NON_UNIQUE)
results = []


def inspect(win, stopping):
    try:
        if win.session:
            return True
        result = win.last
        assert result is not None and result['host']['disposal'] == 'confirmed', result
        assert win.values[3].get_text() == '폐기 확인'
        assert win.start.get_sensitive() and not win.stop.get_sensitive()
        assert win.copy.get_sensitive()
        path = Path(win.location.get_text())
        assert path.stat().st_mode & 0o777 == 0o600
        disk = json.loads(path.read_text())
        assert disk.pop('recorded_utc') and disk == result
        if stopping:
            assert result['status'] == 'cancelled' and not result['guest']['events'], result
            assert win.state.get_text() == '중지됨' and '미완료' in win.disk.get_text()
        else:
            assert result['status'] == 'complete' and len(result['guest']['events']) == 10
            assert '재읽기 확인' in win.disk.get_text()
            assert 'dash' in win.tree.get_text() and win.values[2].get_text() == '10 / 10'
        counts = {line.split(':')[0]:int(line.split()[1]) for line in Path('/proc/self/smaps_rollup').read_text().splitlines() if line.startswith(('Rss:', 'Pss:', 'Private_Dirty:'))}
        peak = next(int(line.split()[1]) for line in Path('/proc/self/status').read_text().splitlines() if line.startswith('VmHWM:'))
        results.append({'gui_process_peak_rss_kib':peak, 'rusage_self_maxrss_kib':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss, 'gui_rollup_kib':counts,
                        'state':win.state.get_text(),'disposal':win.values[3].get_text(),
                        'report_verified':True, 'width':win.get_width(), 'height':win.get_height()})
        if len(results) == 1:
            win.live.emit('clicked')
            GLib.timeout_add(40, interact, win, [])
            return False
        if not stopping:
            assert result['host']['display']['frames'] == 5
            results[-1]['frames'] = 5
            results[-1]['gtk_click_and_key_changed_texture'] = True
            win.start.emit('clicked')
            GLib.timeout_add(100, stop, win)
            return False
    except Exception:
        traceback.print_exc()
    app.quit()
    return False


def interact(win, pictures):
    try:
        assert win.session, win.last
        if win.session.frames <= len(pictures):
            return True
        assert win.canvas.get_visible() and win.done.get_sensitive()
        texture = win.picture.get_paintable()
        assert (texture.get_width(), texture.get_height()) == (160,96)
        pixels = texture.save_to_png_bytes().get_data()
        assert pixels not in pictures
        pictures.append(pixels)
        if len(pictures) == 1:
            win.click.emit('pressed', 1, win.picture.get_width()/2, win.picture.get_height()/2)
        elif len(pictures) == 2:
            assert not win.keys.emit('key-pressed', Gdk.KEY_Left, 0, Gdk.ModifierType.CONTROL_MASK)
            assert win.keys.emit('key-pressed', Gdk.KEY_Right, 0, Gdk.ModifierType(0))
        else:
            (ROOT/'docs/evidence/apps/modes-frame.png').write_bytes(pixels)
            win.done.emit('clicked')
            GLib.timeout_add(50, inspect, win, False)
            return False
        return True
    except Exception:
        traceback.print_exc()
        if win.session:
            win.session.stop()
            win.session.finish()
        app.quit()
        return False


def stop(win):
    win.stop.emit('clicked')
    GLib.timeout_add(50, inspect, win, True)
    return False


def activate(app):
    win = Dashboard(app, Path(tmp) / 'vault')
    win.present()
    win.temporary.emit("clicked")
    win.start.emit('clicked')
    GLib.timeout_add(50, inspect, win, False)
    GLib.timeout_add_seconds(25, lambda: app.quit())


app.connect('activate', activate)
with tempfile.TemporaryDirectory() as tmp:
    app.run([sys.argv[0]])
print(json.dumps(results, ensure_ascii=False, indent=2))
sys.exit(0 if len(results)==3 else 1)
