"""GTK integration with a throwaway folder and one synthetic, unprivileged shell input."""
from pathlib import Path
import hashlib
import json
import secrets
import sys
import tempfile
import time
import traceback
from analysis_gui import Dashboard, Gtk, Gio, GLib
from check_analysis import clean
from folder_gui import IDLE

app = Gtk.Application(application_id='local.myvm.ModeChecks',flags=Gio.ApplicationFlags.NON_UNIQUE)
passed = {}
tmp = tempfile.TemporaryDirectory()
root = Path(tmp.name)
password = secrets.token_urlsafe(24)


def activate(app):
    try:
        clean()
        win = Dashboard(app,root/'folder')
        win.present()
        f = win.folder
        assert f.get_visible() and not win.analysis.get_visible() and f.creating
        f.password.set_text(password)
        f.again.set_text(password)
        f.unlock.emit('clicked')
        assert f.content.get_visible() and not f.password.get_text()
        f.new.emit('clicked')
        f.note_name.set_text('테스트')
        f.note.get_buffer().set_text('private test value')
        f.save.emit('clicked')
        assert f.vault.read_small('테스트.txt')==b'private test value'
        f.files.select_row(f.files.get_row_at_index(0))
        f.view.emit('clicked')
        assert f.note.get_buffer().get_char_count()>0
        f.last_input=time.monotonic()-IDLE-1
        f.timeout()
        assert f.vault.key is None and f.note.get_buffer().get_char_count()==0
        assert not f.files.get_first_child() and not f.creating
        f.password.set_text(password)
        f.unlock.emit('clicked')
        assert f.vault.read_small('테스트.txt')==b'private test value'
        test = root/'fixture.sh'
        test.write_bytes(b'#!/bin/sh\necho example > example\nexit 17\n')
        digest = hashlib.sha256(test.read_bytes()).hexdigest()
        f.vault.add(test)
        f.refresh()
        f.files.select_row(f.files.get_row_at_index(0))
        f.analyze_button.emit('clicked')
        assert f.vault.key is None and win.analysis.get_visible()
        assert win.data==test.read_bytes() and not win.session
        passed.update(encrypted_note=True,auto_lock=True,lock_on_switch=True,folder_snapshot=True)
        win.personal.emit('clicked')
        assert win.data is None and not f.content.get_visible()
        win.temporary.emit('clicked')
        win.select_input(str(test))
        assert win.execute.get_sensitive()
        test.write_bytes(b'#!/bin/sh\nexit 25\n')
        win.execute.emit('clicked')
        assert win.session is not None and not win.personal.get_sensitive()
        GLib.timeout_add(50,inspect,win,digest)
        GLib.timeout_add_seconds(20,lambda:app.quit())
    except Exception:
        traceback.print_exc()
        app.quit()


def inspect(win,digest):
    try:
        if win.session:
            return True
        report=win.last
        assert report['status']=='complete' and report['input']['sha256']==digest,report
        assert report['guest']['exit_code']==17 and report['guest']['events'][8]['value']==1
        assert len(report['guest']['events'])==18 and report['guest']['behavior']['fs_writes']>=1
        assert win.values[2].get_text()=='18 / 18'
        assert win.state.get_text()=='분석 종료'
        assert win.personal.get_sensitive() and not win.execute.get_sensitive()
        saved=Path(win.location.get_text()).read_text()
        assert 'fixture.sh' not in saved and 'example' not in saved and 'private test value' not in saved
        if not passed.get('mock_net_gui'):
            win.mock_net.set_active(True)
            assert '24 MiB' in win.values[0].get_text()
            sim_script = root / 'sim.sh'
            sim_script.write_bytes(b'#!/bin/sh\ntest -r /etc/resolv.conf && echo hi > /tmp/ok && exit 17\n')
            sim_digest = hashlib.sha256(sim_script.read_bytes()).hexdigest()
            win.select_input(str(sim_script))
            win.execute.emit('clicked')
            passed['mock_net_gui'] = True
            GLib.timeout_add(50, inspect_sim, win, sim_digest, digest)
            return False
        finish_check(win, digest, report)
    except Exception:
        traceback.print_exc()
        app.quit()
    return False


def inspect_sim(win, sim_digest, orig_digest):
    try:
        if win.session:
            return True
        report = win.last
        assert report['status'] == 'complete' and report['scenario'] == 'linux-file-mock-net-v1', report
        assert report['input']['sha256'] == sim_digest and report['guest']['exit_code'] == 17, report
        assert report['host']['guest_mib'] == 24 and '격리 모의망' in win.net_status.get_text()
        finish_check(win, orig_digest, report)
    except Exception:
        traceback.print_exc()
        app.quit()
    return False


def finish_check(win, digest, report):
    try:
        win.personal.emit('clicked')
        assert not win.mock_net.get_active()
        f=win.folder
        assert not f.content.get_visible()
        f.password.set_text(password)
        f.unlock.emit('clicked')
        assert f.vault.read_small('테스트.txt')==b'private test value'
        assert hashlib.sha256(f.vault.read_small('fixture.sh')).hexdigest()==digest
        f.lock()
        clean()
        passed.update(input_snapshot=True, file_exit_code=17, temp_entries=1,
                      folder_unchanged=True, disposal=report['host']['disposal'],
                      guest_mib=report['host']['guest_mib'],worker_peak_bytes=report['host']['worker_peak_bytes'],
                      gtk_peak_rss_kib=next(int(line.split()[1]) for line in Path('/proc/self/status').read_text().splitlines() if line.startswith('VmHWM:')))
    except Exception:
        traceback.print_exc()
    app.quit()


app.connect('activate',activate)
app.run([sys.argv[0]])
print(json.dumps(passed,indent=2))
sys.exit(0 if passed.get('folder_unchanged') else 1)
