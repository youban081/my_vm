"""Desktop to real guest, one synthetic app at a time. No access to a personal vault."""
from pathlib import Path
import json
import secrets
import sys
import tempfile
import time
import traceback
from analysis_gui import Dashboard, Gtk, Gio, GLib
from check_analysis import clean
from analysis import REPORTS
from folder_gui import IDLE
from vault import APP


def execute():
    app=Gtk.Application(application_id='local.myvm.AppChecks',flags=Gio.ApplicationFlags.NON_UNIQUE)
    passed={}
    temp=tempfile.TemporaryDirectory()
    pw=secrets.token_urlsafe(24)
    root=Path(temp.name)
    def flow():
        clean()
        before=set(REPORTS.glob('*.json'))
        win=Dashboard(app,root/'folder')
        win.present()
        f=win.folder
        lib=f.apps
        def unlock():
            f.password.set_text(pw)
            if f.creating:
                f.again.set_text(pw)
            f.unlock.emit('clicked')
            assert f.vault.key is not None
            f.apps_tab.emit('clicked')
            assert lib.get_visible() and not f.file_panel.get_visible()
        def output():
            buf=lib.output.get_buffer()
            return buf.get_text(*buf.get_bounds(),False)
        def run(line=''):
            lib.input.set_text(line)
            lib.start.emit('clicked')
            assert lib.current and not win.temporary.get_sensitive()
            win.switch(True)
            assert not win.analysis.get_visible()
            while lib.current:
                yield
            clean()
        unlock()
        lib.counter.emit('clicked')
        assert lib.selected()=='카운터.sh'
        yield from run()
        assert '현재 값  1' in output(),(output(), f.message.get_text())
        yield from run('wrong')
        assert '종료 코드 2' in f.message.get_text()
        f.last_input=time.monotonic()-IDLE-1
        f.timeout()
        assert not output() and not lib.selected() and f.vault.key is None
        unlock()
        yield from run('+')
        assert '현재 값  2' in output()
        lib.journal.emit('clicked')
        yield from run('합성 테스트')
        assert '합성 테스트' in output(), (output(), f.message.get_text())
        f.lock()
        unlock()
        yield from run()
        assert '합성 테스트' in output()
        for i in range(10):
            yield from run(f'기록 {i}')
        assert '합성 테스트' not in output() and output().count('·')==10 and '기록 0' in output()
        lib.remove.emit('clicked')
        dlg=next(w for w in Gtk.Window.list_toplevels() if isinstance(w,Gtk.MessageDialog))
        dlg.emit('response',Gtk.ResponseType.OK)
        assert list(f.vault.items)==[APP+'카운터.sh']
        path=root/'hang.sh'
        path.write_bytes(b'#!/bin/sh\necho temporary > file; while :; do :; done\n')
        f.files_tab.emit('clicked')
        f.vault.add(path)
        f.refresh()
        f.files.select_row(f.files.get_row_at_index(0))
        f.install_button.emit('clicked')
        assert lib.selected()==path.name and f.vault.read_small(path.name)==path.read_bytes()
        f.vault.remove(path.name)
        f.refresh()
        assert lib.selected()==path.name
        rev=f.vault.items['app/hang.sh'][0]
        lib.start.emit('clicked')
        assert lib.current
        f.lock()
        while lib.current:
            yield
        clean()
        assert not output() and not lib.selected()
        unlock()
        assert f.vault.items['app/hang.sh'][0]==rev
        f.files_tab.emit('clicked')
        assert not f.files.get_first_child()
        win.switch(True)
        assert win.analysis.get_visible() and f.vault.key is None
        assert set(REPORTS.glob('*.json'))==before
        passed.update(folder_install=True, journal_rotation=True, install=True, run=True, nonzero_rollback=True, reopen=True, unicode=True,
                      auto_lock=True, remove=True, locked_during_run=True, no_analysis_report=True,
                      gtk_peak_kib=next(int(l.split()[1]) for l in Path('/proc/self/status').read_text().splitlines() if l.startswith('VmHWM:')))
        win.close()
    steps=flow()
    def tick():
        try:
            next(steps)
            return True
        except StopIteration:
            pass
        except Exception:
            traceback.print_exc()
        app.quit()
        return False
    app.connect('activate',lambda app: (app.hold(),GLib.timeout_add(40,tick),GLib.timeout_add_seconds(50,app.quit)))
    app.run([sys.argv[0]])
    temp.cleanup()
    print(json.dumps(passed,indent=2))
    return int(not passed)


if __name__=='__main__':
    sys.exit(execute())
