"""GTK4 isolated VPN URL download and file selection/review dialog.

Never opens, renders, or prefetches URLs on the host, never writes downloaded
bytes to disk, never passes URLs via argv, and wipes staged memory on discard
or handoff.
"""
import hashlib
import os
from pathlib import Path
import signal
import subprocess

from gi.repository import GLib, Gtk

from analysis import ROOT, VM, describe
from download_gateway import verify_dlf1
from download_url import MAX_DOWNLOAD_BYTES, validate_https_url, wipe_bytearray
from i18n import tr
from ui_theme import H, V, box, label

GATEWAY = ROOT / 'tools/download_gateway.py'
PROFILE_PATH = Path.home() / '.config/my_vm/download.conf'


def check_vpn_profile(profile_path: Path = PROFILE_PATH) -> bool:
    """Run offline syntax check via vmctl without exposing profile contents."""
    try:
        fd = os.open(profile_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return False
    try:
        with os.fdopen(fd, 'rb', buffering=0) as f:
            res = subprocess.run(
                [str(VM), 'secure-download-check'],
                stdin=f,
                capture_output=True,
                timeout=4,
            )
            return res.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


class DownloadDialog(Gtk.Window):
    """Modal dialog for isolated HTTPS URL download and explicit file review."""

    def __init__(self, parent, on_stage, *, profile_path: Path = PROFILE_PATH):
        super().__init__(
            title=tr('dl.win_title'),
            transient_for=parent,
            destroy_with_parent=True,
            modal=True,
            default_width=660,
            default_height=540,
        )
        self._on_stage = on_stage
        self._profile_path = profile_path
        self._proc = None
        self._out_r = None
        self._out_buf = bytearray()
        self._staged_buf: bytearray | None = None
        self._staged_supported = False
        self._poll_id = None
        self.connect('close-request', self._on_close_request)

        body = Gtk.Box(
            orientation=V,
            spacing=12,
            margin_start=20,
            margin_end=20,
            margin_top=16,
            margin_bottom=16,
        )
        self.set_child(body)

        heading = label(tr('dl.title'), 'section')
        body.append(heading)
        sub = label(tr('dl.sub'), 'sub', wrap=True)
        body.append(sub)

        pills = box(body, H, 6)
        for key in ('dl.pill.vpn_only', 'dl.pill.no_lan', 'dl.pill.no_redirect', 'dl.pill.mem_only'):
            pills.append(label(tr(key), 'sec-pill'))

        self.profile_ok = check_vpn_profile(self._profile_path)
        self.profile_label = label(
            tr('dl.profile_ok' if self.profile_ok else 'dl.profile_missing'),
            'sec-pill' if self.profile_ok else 'sec-pill-warn',
            wrap=True,
        )
        body.append(self.profile_label)

        # Step 1: URL input card
        url_card = box(body, gap=8, style='card')
        url_card.append(label(tr('dl.url_heading'), 'section'))
        url_row = box(url_card, H, 8)
        self.url_entry = Gtk.Entry(hexpand=True)
        self.url_entry.set_placeholder_text('https://example.org/file')
        self.url_entry.connect('activate', lambda _: self.start_download())
        url_row.append(self.url_entry)

        self.start_btn = Gtk.Button(label=tr('dl.start_btn'))
        self.start_btn.add_css_class('start')
        self.start_btn.set_sensitive(self.profile_ok)
        self.start_btn.connect('clicked', lambda _: self.start_download())
        url_row.append(self.start_btn)

        self.cancel_btn = Gtk.Button(label=tr('dl.cancel_btn'), sensitive=False)
        self.cancel_btn.add_css_class('stop')
        self.cancel_btn.connect('clicked', lambda _: self.cancel_download())
        url_row.append(self.cancel_btn)

        self.status_label = label(tr('dl.status_idle'), 'sub', wrap=True)
        url_card.append(self.status_label)

        # Step 2: Received file selection & review card
        self.review_card = box(body, gap=8, style='card')
        self.review_card.append(label(tr('dl.review_heading'), 'section'))
        self.review_tunnel = label(tr('dl.review_waiting'), 'sub', wrap=True)
        self.review_card.append(self.review_tunnel)
        self.review_format = label('', wrap=True)
        self.review_card.append(self.review_format)
        self.review_size = label('', 'time')
        self.review_card.append(self.review_size)
        self.review_hash = label('', 'time', wrap=True)
        self.review_hash.set_selectable(True)
        self.review_card.append(self.review_hash)
        self.review_note = label(tr('dl.hash_note'), 'warning', wrap=True)
        self.review_card.append(self.review_note)

        # Bottom action bar
        actions = box(body, H, 10)
        actions.set_halign(Gtk.Align.END)
        self.discard_btn = Gtk.Button(label=tr('dl.discard_btn'))
        self.discard_btn.add_css_class('stop')
        self.discard_btn.connect('clicked', lambda _: self._discard_and_close())
        actions.append(self.discard_btn)

        self.handoff_btn = Gtk.Button(label=tr('dl.handoff_btn'), sensitive=False)
        self.handoff_btn.add_css_class('start')
        self.handoff_btn.connect('clicked', lambda _: self._handoff_and_close())
        actions.append(self.handoff_btn)

    def _clear_staged(self) -> None:
        wipe_bytearray(self._staged_buf)
        self._staged_buf = None
        self._staged_supported = False
        self.handoff_btn.set_sensitive(False)

    def _kill_proc(self) -> None:
        if self._poll_id is not None:
            GLib.source_remove(self._poll_id)
            self._poll_id = None
        if self._proc is not None:
            if self._proc.poll() is None:
                try:
                    os.killpg(self._proc.pid, signal.SIGKILL)
                except OSError:
                    pass
                try:
                    self._proc.wait(timeout=2)
                except subprocess.SubprocessError:
                    pass
            self._proc = None
        if self._out_r is not None:
            try:
                os.close(self._out_r)
            except OSError:
                pass
            self._out_r = None
        wipe_bytearray(self._out_buf)

    def start_download(self) -> None:
        if self._proc is not None:
            return
        self._clear_staged()
        raw_url = self.url_entry.get_text().strip()
        try:
            validate_https_url(raw_url)
        except ValueError as err:
            self.status_label.set_text(tr('dl.err_url', reason=str(err)))
            return

        if not check_vpn_profile(self._profile_path):
            self.status_label.set_text(tr('dl.profile_missing'))
            self.start_btn.set_sensitive(False)
            return

        r_fd, w_fd = os.pipe()
        os.set_blocking(r_fd, False)
        self._out_r = r_fd
        wipe_bytearray(self._out_buf)
        env = {'PATH': '/usr/sbin:/usr/bin', 'HOME': str(Path.home())}
        try:
            proc = subprocess.Popen(
                ['/usr/bin/python3', '-I', str(GATEWAY), '--fetch-url', '--out-fd', str(w_fd)],
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                pass_fds=(w_fd,),
                env=env,
                start_new_session=True,
            )
        except OSError:
            os.close(r_fd)
            os.close(w_fd)
            self._out_r = None
            self.status_label.set_text(tr('dl.err_exec'))
            return
        os.close(w_fd)
        try:
            assert proc.stdin is not None
            proc.stdin.write((raw_url + '\n').encode('ascii'))
            proc.stdin.close()
        except OSError:
            pass
        # Clear URL entry immediately after sending so it is not retained in UI memory.
        self.url_entry.set_text('')
        self._proc = proc
        self.url_entry.set_sensitive(False)
        self.start_btn.set_sensitive(False)
        self.cancel_btn.set_sensitive(True)
        self.status_label.set_text(tr('dl.status_running'))
        self.review_tunnel.set_text(tr('dl.review_waiting'))
        self.review_format.set_text('')
        self.review_size.set_text('')
        self.review_hash.set_text('')
        self._poll_id = GLib.timeout_add(40, self._poll)

    def _drain_pipe(self) -> None:
        if self._out_r is None:
            return
        max_env = 40 + MAX_DOWNLOAD_BYTES + 1
        while len(self._out_buf) < max_env:
            try:
                chunk = os.read(self._out_r, 8192)
            except BlockingIOError:
                break
            except OSError:
                break
            if not chunk:
                break
            self._out_buf.extend(chunk)

    def _poll(self) -> bool:
        if self._proc is None:
            self._poll_id = None
            return False
        self._drain_pipe()
        rc = self._proc.poll()
        if rc is None:
            return True
        self._drain_pipe()
        stderr_txt = ''
        if self._proc.stderr is not None:
            try:
                stderr_txt = self._proc.stderr.read(256).decode('ascii', errors='replace').strip()
            except OSError:
                pass
        envelope, self._out_buf = self._out_buf, bytearray()
        self._kill_proc()
        self.url_entry.set_sensitive(True)
        self.start_btn.set_sensitive(check_vpn_profile(self._profile_path))
        self.cancel_btn.set_sensitive(False)
        if rc != 0:
            wipe_bytearray(envelope)
            self.status_label.set_text(tr('dl.err_failed', detail=stderr_txt or 'refused'))
            return False
        try:
            self.stage_dlf1(envelope)
        except ValueError:
            self.status_label.set_text(tr('dl.err_envelope'))
        finally:
            wipe_bytearray(envelope)
        return False

    def stage_dlf1(self, envelope: bytes | bytearray) -> None:
        """Verify a DLF1 envelope and populate the file selection/review card."""
        self._clear_staged()
        hex_digest = verify_dlf1(envelope)
        length = len(envelope) - 40
        self.status_label.set_text(tr('dl.status_done'))
        self.review_tunnel.set_text(tr('dl.tunnel_closed'))
        self.review_size.set_text(tr('dl.review_size', bytes=length))
        self.review_hash.set_text(f'SHA-256   {hex_digest}')
        try:
            if length > 65536:
                raise ValueError('analysis limit')
            self._staged_buf = bytearray(memoryview(envelope)[40:])
            info = describe(self._staged_buf)
            self._staged_supported = True
            self.review_format.set_text(tr('dl.format_ok', fmt=info['type']))
            self.handoff_btn.set_sensitive(True)
        except ValueError:
            self._clear_staged()
            self.review_format.set_text(tr('dl.format_unsupported'))
            self.handoff_btn.set_sensitive(False)

    def cancel_download(self) -> None:
        self._kill_proc()
        self._clear_staged()
        self.url_entry.set_sensitive(True)
        self.start_btn.set_sensitive(check_vpn_profile(self._profile_path))
        self.cancel_btn.set_sensitive(False)
        self.status_label.set_text(tr('dl.status_cancelled'))

    def _handoff_and_close(self) -> None:
        if self._staged_buf is None or not self._staged_supported:
            return
        payload = bytes(self._staged_buf)
        self._clear_staged()
        self.url_entry.set_text('')
        self._on_stage(payload)
        self.destroy()

    def _discard_and_close(self) -> None:
        self._kill_proc()
        self._clear_staged()
        self.url_entry.set_text('')
        self.destroy()

    def _on_close_request(self, *_):
        self._kill_proc()
        self._clear_staged()
        self.url_entry.set_text('')
        return False
