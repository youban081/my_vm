"""Live GTK4 test for the VPN Download & File Selection/Review screen and offline KVM handoff."""
import hashlib
import os
from pathlib import Path
import sys
import tempfile
import time

os.environ.setdefault('GSK_RENDERER', 'cairo')
os.environ.setdefault('MY_VM_LANG', 'ko')

import gi
gi.require_version('Gtk', '4.0')
from gi.repository import Gio, GLib, Gtk

from analysis_gui import Dashboard
from check_mock_net import check_scopes_clean
from download_gateway import encode_dlf1
from i18n import tr

BODY = b'#!/bin/sh\nexit 23\n'


def pump(timeout=0.5):
    ctx = GLib.MainContext.default()
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        while ctx.iteration(False):
            pass
        time.sleep(0.01)


def main():
    if not __debug__:
        raise RuntimeError('assertions required')
    check_scopes_clean()
    done = {}

    def on_activate(app):
        with tempfile.TemporaryDirectory() as tmp:
            win = Dashboard(app, directory=Path(tmp))
            win.present()
            pump(0.25)

            # Switch to Disposable Analysis tab.
            win.switch(True)
            pump(0.15)
            assert win.analysis.get_visible()
            assert win.download_btn.get_sensitive()

            # Open Download & File Selection dialog (vault must be locked).
            dlg = win.open_download_dialog()
            assert dlg is not None
            assert win.folder.vault.key is None
            pump(0.15)

            # 1. Invalid URLs must be rejected without echoing URL or enabling handoff.
            for bad in ('http://127.0.0.1/a', 'https://169.254.169.254/latest', 'https://user:pw@example.org/x'):
                dlg.url_entry.set_text(bad)
                dlg.start_download()
                pump(0.05)
                assert not dlg.handoff_btn.get_sensitive()
                assert bad not in dlg.status_label.get_text()

            # 2. Unsupported file format must be displayed and refused for handoff.
            dlg.stage_dlf1(encode_dlf1(b'plain text payload not executable'))
            pump(0.05)
            assert not dlg.handoff_btn.get_sensitive()
            assert tr('dl.format_unsupported') in dlg.review_format.get_text()

            # 3. Supported file format enables explicit handoff with SHA-256 and byte size.
            dlg.stage_dlf1(encode_dlf1(BODY))
            pump(0.05)
            assert dlg.handoff_btn.get_sensitive()
            expected_sha = hashlib.sha256(BODY).hexdigest()
            assert expected_sha in dlg.review_hash.get_text()
            assert f'{len(BODY)}' in dlg.review_size.get_text()

            # 4. Click handoff -> stages bytes in Dashboard and wipes dialog buffer.
            dlg.handoff_btn.emit('clicked')
            pump(0.15)
            assert dlg._staged_buf is None
            assert win.data == BODY
            assert win.execute.get_sensitive()
            assert win.location.get_text() == tr('ana.loc.staged_vpn')

            # 5. Run real offline KVM analysis on the staged file!
            win.run_session(win.execute)
            deadline = time.monotonic() + 25
            while win.session is not None and time.monotonic() < deadline:
                pump(0.1)
            assert win.session is None, 'offline KVM session timed out'
            assert win.last is not None
            assert win.last['status'] == 'complete'
            assert win.last['host']['disposal'] == 'confirmed'
            assert win.last['host']['network_mode'] == 'offline'
            assert win.last['host']['network_device'] is False
            assert win.last['input']['sha256'] == expected_sha
            assert win.last['guest']['exit_code'] == 23
            done['worker_peak_bytes'] = win.last['host']['worker_peak_bytes']
            win.close()
            pump(0.1)

    app = Gtk.Application(application_id='local.myvm.CheckDownloadGui', flags=Gio.ApplicationFlags.NON_UNIQUE)
    app.connect('activate', on_activate)
    rc = app.run([])
    assert rc == 0
    check_scopes_clean()
    print('download GTK UI + offline KVM handoff passed; worker_peak_bytes', done['worker_peak_bytes'])


if __name__ == '__main__':
    main()
