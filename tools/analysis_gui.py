"""Native host dashboard. The system GTK runtime is loaded only for the GUI."""
import ctypes
import os
import subprocess
import sys
import time
import resource
os.environ.setdefault("GSK_RENDERER", "cairo")
import gi
gi.require_version('Gtk', '4.0')
from gi.repository import Gtk, Gdk, GLib, Gio
from folder_gui import Folder, choose, HOME
from analysis import ROOT, VM, describe, snapshot, FILE_LABELS, LABELS, Session, detail, failure, save, metadata, point, rgb, WIDTH, HEIGHT
import i18n
from i18n import tr, timeline_labels
from ui_theme import H, V, box, install_theme, label


def _harden_gui_process():
    """Disable core dumps and non-root ptrace attachment on the GTK UI process."""
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    try:
        libc = ctypes.CDLL('libc.so.6', use_errno=True)
        # PR_SET_DUMPABLE = 4
        if libc.prctl(4, 0, 0, 0, 0) == 0:
            return True
    except OSError:
        pass
    return False


def _pending_orphans():
    sessions = ROOT / '.state/stage3/sessions'
    try:
        if sessions.is_dir():
            return sum(1 for _ in sessions.iterdir())
    except OSError:
        pass
    return 0


class Dashboard(Gtk.ApplicationWindow):
    def __init__(self, app, directory=HOME):
        super().__init__(application=app, title=tr('win.title.vault'), default_width=1020, default_height=780)
        self.dumpable_locked = _harden_gui_process()
        self.session = None
        self.data = None
        self.file_mode = False
        self.last = None
        self.closing = False
        self.live_screen = False
        self.connect('close-request', self.close_requested)
        install_theme()
        root = Gtk.Box(orientation=V)
        self.set_child(root)
        nav = box(root,H,12,'top')
        self.brand_label = label(tr('nav.brand'), 'title', True)
        nav.append(self.brand_label)
        self.personal = Gtk.Button(label=tr('nav.vault'))
        self.temporary = Gtk.Button(label=tr('nav.analysis'))
        nav.append(self.personal)
        nav.append(self.temporary)
        self.licenses = Gtk.Button(label=tr('nav.licenses'))
        self.licenses.set_tooltip_text(tr('nav.licenses_tip'))
        nav.append(self.licenses)
        self.lang_select = Gtk.DropDown.new_from_strings(list(i18n.LANGUAGE_LABELS))
        self.lang_select.set_tooltip_text(tr('nav.lang_tip'))
        self.lang_select.set_selected(i18n.LANGUAGES.index(i18n.get_lang()))
        self._lang_syncing = False
        self.lang_select.connect('notify::selected', self._lang_changed)
        nav.append(self.lang_select)
        def open_notices(_):
            from notices import show
            show(self)
        self.licenses.connect('clicked', open_notices)
        self.personal.connect('clicked',lambda _: self.switch(False))
        self.temporary.connect('clicked',lambda _: self.switch(True))
        sec_bar = box(root, H, 8, 'sec-bar')
        self.kvm_ok = os.access('/dev/kvm', os.R_OK | os.W_OK)
        self.kvm_pill = label(tr('sec.kvm_ok' if self.kvm_ok else 'sec.kvm_no'), 'sec-pill' if self.kvm_ok else 'sec-pill-warn')
        sec_bar.append(self.kvm_pill)
        self.offline_pill = label(tr('sec.offline'), 'sec-pill')
        sec_bar.append(self.offline_pill)
        self.seccomp_pill = label(tr('sec.guest_seccomp'), 'sec-pill')
        sec_bar.append(self.seccomp_pill)
        self.devices_pill = label(tr('sec.no_devices'), 'sec-pill')
        sec_bar.append(self.devices_pill)
        self.custody_pill = label(tr('sec.custody_locked'), 'sec-pill')
        sec_bar.append(self.custody_pill)
        self.dumpable_pill = None
        if self.dumpable_locked:
            self.dumpable_pill = label(tr('sec.dumpable'), 'sec-pill')
            sec_bar.append(self.dumpable_pill)
        self.orphan_bar = box(root, H, 10, 'orphan-bar')
        self.orphan_label = label('', '', True, True)
        self.orphan_bar.append(self.orphan_label)
        self.recover_btn = Gtk.Button(label=tr('orphan.btn'))
        self.recover_btn.add_css_class('stop')
        self.recover_btn.connect('clicked', self.recover_orphans)
        self.orphan_bar.append(self.recover_btn)
        self.orphan_bar.set_visible(False)
        self.folder = Folder(self,directory)
        root.append(self.folder)
        activity = Gtk.EventControllerLegacy()
        activity.set_propagation_phase(Gtk.PropagationPhase.CAPTURE)
        activity.connect('event',self.folder.touch)
        self.folder.add_controller(activity)
        analysis = self.analysis = box(root,V,0)
        top = box(analysis, H, 10, 'top')
        heading = box(top, gap=3)
        heading.set_hexpand(True)
        self.ana_heading = label(tr('ana.title'), 'section')
        self.ana_sub = label(tr('ana.sub'), 'sub')
        heading.append(self.ana_heading)
        heading.append(self.ana_sub)
        self.select = Gtk.Button(label=tr('ana.select_file'))
        self.select.connect('clicked', self.choose_input)
        top.append(self.select)
        self.download_btn = Gtk.Button(label=tr('ana.download_url'))
        self.download_btn.connect('clicked', self.open_download_dialog)
        top.append(self.download_btn)
        self.execute = Gtk.Button(label=tr('ana.run_isolated'), sensitive=False)
        self.execute.add_css_class('start')
        self.execute.connect('clicked',self.run_session)
        top.append(self.execute)
        self.live = Gtk.Button(label=tr('ana.guest_screen'), valign=Gtk.Align.CENTER)
        self.live.connect('clicked', self.run_session)
        top.append(self.live)
        self.start = Gtk.Button(label=tr('ana.selftest'), valign=Gtk.Align.CENTER)
        self.start.add_css_class('start')
        self.start.connect('clicked', self.run_session)
        top.append(self.start)
        self.stop = Gtk.Button(label=tr('ana.emergency_stop'), sensitive=False, valign=Gtk.Align.CENTER)
        self.stop.add_css_class('stop')
        self.stop.connect('clicked', self.cancel)
        top.append(self.stop)
        scroll = Gtk.ScrolledWindow(vexpand=True)
        analysis.append(scroll)
        body = Gtk.Box(orientation=V, spacing=14, margin_start=22, margin_end=22, margin_top=18, margin_bottom=18)
        scroll.set_child(body)
        self.notice = label(tr('ana.notice'), 'warning',wrap=True)
        body.append(self.notice)
        strip = box(body, H, 12)
        strip.set_homogeneous(True)
        self.metric_labels = []
        self.values = []
        for title_key, val_key in [
            ('ana.metric.guest', 'ana.before_check'),
            ('ana.metric.worker_peak', 'ana.before_measure'),
            ('ana.metric.events', 'ana.waiting'),
            ('ana.metric.disposal', 'ana.before_run'),
        ]:
            cell = box(strip, gap=6, style='card')
            ml = label(tr(title_key), 'sub')
            self.metric_labels.append((ml, title_key))
            cell.append(ml)
            self.values.append(label(tr(val_key), 'value'))
            cell.append(self.values[-1])
        split = box(body, H, 14)
        side = box(split, gap=12)
        side.set_size_request(296,-1)
        card = box(side, gap=9, style='card')
        self.env_title = label(tr('ana.env.title'), 'section')
        card.append(self.env_title)
        self.host_cpu_label = label(
            tr('ana.env.host_cpu_ok' if self.kvm_ok else 'ana.env.host_cpu_no', cpus=os.cpu_count()),
            'sub',
        )
        card.append(self.host_cpu_label)
        self.input_type = label('probe.sh   ·   Ubuntu dash',wrap=True)
        card.append(self.input_type)
        self.hash = label('','time')
        card.append(self.hash)
        try:
            m = metadata()
            self.values[0].set_text(f"{m['guest_mib']} MiB  ·  1 vCPU")
            self.hash.set_text('SHA-256   ' + m['probe_sha256'][:16] + '…')
            self.hash.set_tooltip_text(m['probe_sha256'])
        except (KeyError, OSError, ValueError):
            self.hash.set_text(tr('ana.hash_error'))
        self.net_status = label(tr('ana.net_offline'), 'sub', wrap=True)
        card.append(self.net_status)
        self.mock_net = Gtk.CheckButton(label=tr('ana.mock_checkbox'))
        self.mock_net.set_tooltip_text(tr('ana.mock_tip'))
        self.mock_net.connect('toggled', self.update_net_mode)
        card.append(self.mock_net)
        self.policy = label(tr('ana.policy_before'),'sub')
        card.append(self.policy)
        self.disk = label(tr('ana.disk_before'),'sub')
        card.append(self.disk)
        tree = box(side, gap=10, style='card')
        self.tree_title = label(tr('ana.tree.title'),'section')
        tree.append(self.tree_title)
        self.tree = label(tr('ana.tree.before'),'time')
        tree.append(self.tree)
        verdict = box(side, gap=10, style='card')
        self.reason_title = label(tr('ana.reason.title'),'section')
        verdict.append(self.reason_title)
        self.reason = label(tr('ana.reason.default'),wrap=True)
        self.reason.set_max_width_chars(25)
        verdict.append(self.reason)
        self.reason_limit = label(tr('ana.reason.limit'),'sub')
        verdict.append(self.reason_limit)
        events = box(split, gap=5, style='card')
        events.set_hexpand(True)
        title = box(events,H)
        self.title_label = label(tr('ana.timeline.title'), 'section', True)
        title.append(self.title_label)
        self.state = label(tr('ana.state.ready'),'pill')
        title.append(self.state)
        self.subtitle = label(tr('ana.timeline.sub'), 'sub')
        events.append(self.subtitle)
        self.canvas = box(events, gap=10)
        self.canvas.set_visible(False)
        self.picture = Gtk.Picture(hexpand=True, vexpand=True, focusable=True, can_shrink=True)
        self.picture.set_content_fit(Gtk.ContentFit.CONTAIN)
        self.picture.set_size_request(320, 240)
        self.picture.add_css_class('screen')
        self.canvas.append(self.picture)
        self.click = Gtk.GestureClick(button=1)
        self.click.connect('pressed', self.clicked)
        self.picture.add_controller(self.click)
        self.keys = Gtk.EventControllerKey()
        self.keys.connect('key-pressed', self.key)
        self.picture.add_controller(self.keys)
        self.screen_hint = label(tr('ana.screen.hint'), 'sub', wrap=True)
        self.canvas.append(self.screen_hint)
        bar = box(self.canvas, H)
        self.feedback = label('', 'time', True)
        bar.append(self.feedback)
        self.done = Gtk.Button(label=tr('ana.screen.done'))
        self.done.connect('clicked', self.finish_display)
        bar.append(self.done)
        self.rows = box(events, gap=2)
        footer = box(body,H,8)
        self.location = label(tr('ana.loc.default'),'sub',True,True)
        self.location.set_selectable(True)
        footer.append(self.location)
        self.copy = Gtk.Button(label=tr('ana.copy_path'), sensitive=False)
        self.copy.connect('clicked', lambda _: self.get_clipboard().set(self.location.get_text()))
        footer.append(self.copy)
        i18n.subscribe(self.retranslate)
        self.connect('destroy', lambda _: i18n.unsubscribe(self.retranslate))
        self.reset_rows()
        self.switch(False)
        self.refresh_security_bar()

    def _lang_changed(self, dd, _pspec):
        if self._lang_syncing:
            return
        idx = dd.get_selected()
        if 0 <= idx < len(i18n.LANGUAGES):
            i18n.set_lang(i18n.LANGUAGES[idx])

    def retranslate(self, _lang=None):
        self._lang_syncing = True
        try:
            idx = i18n.LANGUAGES.index(i18n.get_lang())
            if self.lang_select.get_selected() != idx:
                self.lang_select.set_selected(idx)
        finally:
            self._lang_syncing = False
        self.brand_label.set_text(tr('nav.brand'))
        self.personal.set_label(tr('nav.vault'))
        self.temporary.set_label(tr('nav.analysis'))
        self.licenses.set_label(tr('nav.licenses'))
        self.licenses.set_tooltip_text(tr('nav.licenses_tip'))
        self.lang_select.set_tooltip_text(tr('nav.lang_tip'))
        self.set_title(tr('win.title.analysis' if self.analysis.get_visible() else 'win.title.vault'))
        self.kvm_pill.set_text(tr('sec.kvm_ok' if self.kvm_ok else 'sec.kvm_no'))
        self.offline_pill.set_text(tr('sec.offline'))
        self.seccomp_pill.set_text(tr('sec.guest_seccomp'))
        self.devices_pill.set_text(tr('sec.no_devices'))
        if self.dumpable_pill is not None:
            self.dumpable_pill.set_text(tr('sec.dumpable'))
        self.recover_btn.set_label(tr('orphan.btn'))
        self.ana_heading.set_text(tr('ana.title'))
        self.ana_sub.set_text(tr('ana.sub'))
        self.select.set_label(tr('ana.select_file'))
        self.download_btn.set_label(tr('ana.download_url'))
        self.execute.set_label(tr('ana.run_isolated'))
        self.live.set_label(tr('ana.guest_screen'))
        self.start.set_label(tr('ana.selftest'))
        self.stop.set_label(tr('ana.emergency_stop'))
        self.notice.set_text(tr('ana.notice'))
        for ml, key in self.metric_labels:
            ml.set_text(tr(key))
        self.env_title.set_text(tr('ana.env.title'))
        self.host_cpu_label.set_text(tr('ana.env.host_cpu_ok' if self.kvm_ok else 'ana.env.host_cpu_no', cpus=os.cpu_count()))
        self.mock_net.set_label(tr('ana.mock_checkbox'))
        self.mock_net.set_tooltip_text(tr('ana.mock_tip'))
        self.tree_title.set_text(tr('ana.tree.title'))
        self.reason_title.set_text(tr('ana.reason.title'))
        self.reason_limit.set_text(tr('ana.reason.limit'))
        self.title_label.set_text(tr('ana.timeline.screen' if self.live_screen else 'ana.timeline.title'))
        self.subtitle.set_text(tr('ana.timeline.sub_live' if self.live_screen else 'ana.timeline.sub'))
        self.screen_hint.set_text(tr('ana.screen.hint'))
        self.done.set_label(tr('ana.screen.done'))
        self.copy.set_label(tr('ana.copy_path'))
        if not self.session and self.last is None:
            self.update_net_mode()
            self.state.set_text(tr('ana.state.staged' if self.data is not None else 'ana.state.ready'))
            self.tree.set_text(tr('ana.tree.before'))
            self.policy.set_text(tr('ana.policy_before'))
            self.disk.set_text(tr('ana.disk_ready'))
            self.reason.set_text(tr('ana.reason.staged' if self.data is not None else 'ana.reason.idle'))
            self.location.set_text(tr('ana.loc.staged' if self.data is not None else 'ana.loc.idle'))
            for v in self.values[1:]:
                v.set_text(tr('ana.waiting'))
            self.reset_rows()
        elif self.last is not None:
            self.reset_rows(self.last['guest']['events'])
        self.refresh_security_bar()
        if hasattr(self, 'folder') and hasattr(self.folder, 'retranslate'):
            self.folder.retranslate()

    def refresh_security_bar(self):
        if hasattr(self, 'folder') and self.folder.vault.key is not None:
            try:
                st = self.folder.vault.security_status()
                if st['format'] == 'VMFOLDER2' and st['seccomp'] == 2:
                    self.custody_pill.set_text(tr('sec.custody_seccomp', kib=st['vm_lock_kib']))
                else:
                    self.custody_pill.set_text(tr('sec.custody_open', fmt=st['format']))
            except OSError:
                self.custody_pill.set_text(tr('sec.custody_active'))
        else:
            self.custody_pill.set_text(tr('sec.custody_locked'))
        orphans = _pending_orphans()
        if orphans:
            self.orphan_label.set_text(tr('orphan.banner', count=orphans))
            self.orphan_bar.set_visible(True)
        else:
            self.orphan_bar.set_visible(False)

    def recover_orphans(self, _=None):
        if self.session or self.folder.apps.current:
            return
        uid = os.getuid()
        clean_env = {
            'PATH': '/usr/bin:/bin',
            'LANG': 'C.UTF-8',
            'XDG_RUNTIME_DIR': f'/run/user/{uid}',
            'DBUS_SESSION_BUS_ADDRESS': f'unix:path=/run/user/{uid}/bus',
        }
        try:
            res = subprocess.run(
                [str(VM), 'secure-recover'],
                cwd=ROOT,
                env=clean_env,
                capture_output=True,
                text=True,
                timeout=15,
            )
        except (OSError, subprocess.SubprocessError):
            self.folder.message.set_text(tr('orphan.err_exec'))
            return
        self.refresh_security_bar()
        if res.returncode == 0:
            self.folder.message.set_text(tr('orphan.ok'))
        else:
            self.folder.message.set_text(tr('orphan.err_fail'))

    def switch(self, analysis):
        if self.session or self.folder.apps.current:
            return
        self.folder.lock()
        self.data = None
        self.execute.set_sensitive(False)
        self.personal.set_sensitive(analysis)
        self.temporary.set_sensitive(not analysis)
        self.personal.remove_css_class('start')
        self.temporary.remove_css_class('start')
        (self.temporary if analysis else self.personal).add_css_class('start')
        self.folder.set_visible(not analysis)
        self.analysis.set_visible(analysis)
        self.set_title(tr('win.title.analysis' if analysis else 'win.title.vault'))
        if not analysis:
            self.folder.password.grab_focus()
            self.file_mode = False
            self.mock_net.set_active(False)
            self.input_type.set_text('probe.sh   ·   Ubuntu dash')
            self.hash.set_text(tr('ana.hash_ready'))
            self.hash.set_tooltip_text(None)
            self.last = None
            self.reset_rows()
            self.copy.set_sensitive(False)
            self.location.set_text(tr('ana.loc.idle'))
            self.state.set_text(tr('ana.state.ready'))
            self.tree.set_text(tr('ana.tree.before'))
            self.reason.set_text(tr('ana.reason.idle'))
            self.policy.set_text(tr('ana.policy_before'))
            self.disk.set_text(tr('ana.disk_ready'))
            for value in self.values[1:]:
                value.set_text(tr('ana.waiting'))

    def update_net_mode(self, _=None):
        use_sim = self.mock_net.get_active()
        try:
            m = metadata()
            mib = m['net_guest_mib'] if use_sim else m['guest_mib']
            self.values[0].set_text(f'{mib} MiB  ·  1 vCPU')
        except (KeyError, OSError, ValueError):
            pass
        self.net_status.set_text(tr('ana.net_mock' if use_sim else 'ana.net_offline'))

    def choose_input(self, _):
        choose(self, tr('ana.choose_file'), self.select_input)

    def open_download_dialog(self, _=None):
        if self.session or self.folder.apps.current or not self.analysis.get_visible():
            return None
        self.folder.lock()
        from download_gui import DownloadDialog
        dlg = DownloadDialog(self, lambda payload: self.select_input(None, data=payload, source='vpn'))
        dlg.present()
        return dlg

    def select_input(self, path, data=None, source=None):
        if self.session or not self.analysis.get_visible():
            return
        self.data = None
        self.execute.set_sensitive(False)
        self.copy.set_sensitive(False)
        self.file_mode = True
        self.reset_rows()
        self.state.set_text(tr('ana.state.select'))
        self.last = None
        self.input_type.set_text(tr('ana.input_waiting'))
        self.hash.set_text('')
        self.hash.set_tooltip_text(None)
        self.tree.set_text(tr('ana.tree.before'))
        self.policy.set_text(tr('ana.policy_before'))
        self.disk.set_text(tr('ana.disk_ready'))
        for value in self.values[1:]:
            value.set_text(tr('ana.waiting'))
        try:
            self.data = data if data is not None else snapshot(path)
            info = describe(self.data)
        except (OSError, TypeError, ValueError, RuntimeError):
            self.location.set_text(tr('ana.loc.unsupported'))
            self.reason.set_text(tr('ana.reason.unsupported'))
            return
        self.input_type.set_text(f"{info['type']}   ·   {info['bytes']:,} B")
        self.hash.set_text('SHA-256   ' + info['sha256'][:16] + '…')
        self.hash.set_tooltip_text(info['sha256'])
        if source == 'vpn':
            self.location.set_text(tr('ana.loc.staged_vpn'))
        elif data is not None:
            self.location.set_text(tr('ana.loc.staged_vault'))
        else:
            self.location.set_text(tr('ana.loc.staged'))
        self.reason.set_text(tr('ana.reason.staged'))
        self.execute.set_sensitive(True)
        self.state.set_text(tr('ana.state.staged'))

    def reset_rows(self, events=()):
        while child := self.rows.get_first_child():
            self.rows.remove(child)
        for i, title in enumerate(timeline_labels(self.file_mode)):
            e = events[i] if events else None
            row = box(self.rows,H,12,'row')
            stamp = label(f"{e['boot_us']/1000:.3f} ms" if e else f'{i+1:02d}', 'time')
            stamp.set_width_chars(11)
            row.append(stamp)
            row.append(label(title if e else '—', expand=True, wrap=True))
            row.append(label(detail(e) if e else '', 'sub'))

    def clicked(self, gesture, count, x, y):
        pos = point(x, y, self.picture.get_width(), self.picture.get_height())
        if pos and self.session and self.done.get_sensitive():
            self.picture.grab_focus()
            self.session.send(bytes((1, *pos, 0)))

    def key(self, controller, keyval, code, modifiers):
        keys = {Gdk.KEY_Left:1, Gdk.KEY_Right:2, Gdk.KEY_Up:3, Gdk.KEY_Down:4,
                Gdk.KEY_space:5, Gdk.KEY_c:6, Gdk.KEY_C:6}
        if (keyval not in keys or not self.session or not self.done.get_sensitive()
                or modifiers & (Gdk.ModifierType.CONTROL_MASK | Gdk.ModifierType.ALT_MASK | Gdk.ModifierType.SUPER_MASK)):
            return False
        return self.session.send(bytes((2, keys[keyval], 0, 0)))

    def finish_display(self, _):
        if self.session:
            self.done.set_sensitive(False)
            self.session.send(bytes((3,0,0,0)))
            self.state.set_text(tr('ana.state.disposing'))

    def show_screen(self, live):
        self.live_screen = live
        self.canvas.set_visible(live)
        self.rows.set_visible(not live)
        self.picture.set_paintable(None)
        self.done.set_sensitive(False)
        self.feedback.set_text(tr('ana.screen.connecting'))
        self.title_label.set_text(tr('ana.timeline.screen' if live else 'ana.timeline.title'))
        self.subtitle.set_text(tr('ana.timeline.sub_live' if live else 'ana.timeline.sub'))

    def run_session(self, button):
        if self.session:
            return
        if not self.analysis.get_visible():
            return
        live = button == self.live
        self.file_mode = button == self.execute
        use_sim = bool(self.file_mode and self.mock_net.get_active())
        if self.file_mode and self.data is None:
            return
        data = self.data if self.file_mode else None
        self.data = None
        self.personal.set_sensitive(False)
        self.execute.set_sensitive(False)
        self.select.set_sensitive(False)
        self.download_btn.set_sensitive(False)
        self.mock_net.set_sensitive(False)
        if not self.file_mode:
            self.input_type.set_text('probe.sh   ·   Ubuntu dash')
            self.hash.set_text(tr('ana.hash_builtin'))
            self.hash.set_tooltip_text(None)
        self.show_screen(live)
        self.live.set_sensitive(False)
        self.start.set_sensitive(False)
        self.copy.set_sensitive(False)
        self.last = None
        self.state.remove_css_class('warning')
        self.state.set_text(tr('ana.state.running'))
        self.location.set_text(tr('ana.loc.running'))
        self.reset_rows()
        self.tree.set_text(tr('ana.tree.watching'))
        self.reason.set_text(tr('ana.reason.running'))
        self.policy.set_text(tr('ana.policy_checking'))
        self.disk.set_text(tr('ana.disk_checking'))
        for v in self.values[1:]:
            v.set_text(tr('ana.checking'))
        try:
            self.session = Session(live, data, mock_net=use_sim)
        except (OSError, KeyError, ValueError):
            self.render(failure())
            return
        self.stop.set_sensitive(True)
        GLib.timeout_add(25, self.tick)

    def tick(self):
        if self.session.process.poll() is None:
            if self.session.channel and not self.session.sample and not self.session.stopping:
                try:
                    frame = self.session.frame()
                    if frame:
                        data = GLib.Bytes.new(rgb(frame))
                        texture = Gdk.MemoryTexture.new(WIDTH, HEIGHT, Gdk.MemoryFormat.R8G8B8, data, WIDTH*3)
                        self.picture.set_paintable(texture)
                        if self.session.frames == 1:
                            self.state.set_text(tr('ana.state.input'))
                            self.done.set_sensitive(True)
                            self.picture.grab_focus()
                    remain = max(0, 45 - int(time.monotonic() - self.session.started))
                    self.feedback.set_text(tr('ana.screen.feedback', frames=self.session.frames, remain=remain))
                except (OSError, ValueError, GLib.Error):
                    self.cancel(None)
            return True
        result = self.session.finish()
        self.session = None
        self.render(result)
        if self.closing:
            self.close()
        return False

    def cancel(self, _):
        if self.session:
            self.session.stop()
            self.stop.set_sensitive(False)
            self.state.set_text(tr('ana.state.stopping'))

    def close_requested(self, *_):
        if self.folder.apps.current:
            self.closing = True
            self.folder.lock()
            return True
        if not self.session:
            self.folder.lock()
            self.data = None
            return False
        self.closing = True
        self.cancel(None)
        return True

    def render(self, result):
        self.show_screen(False)
        self.personal.set_sensitive(True)
        self.select.set_sensitive(True)
        self.download_btn.set_sensitive(True)
        self.mock_net.set_sensitive(True)
        self.live.set_sensitive(True)
        self.start.set_sensitive(True)
        self.stop.set_sensitive(False)
        self.last = result
        host = result['host']
        ok = result['status'] == 'complete'
        state_map = {
            'complete': tr('ana.state.done_file' if self.file_mode else 'ana.state.done_diag'),
            'cancelled': tr('ana.state.cancelled'),
            'incomplete': tr('ana.state.incomplete'),
        }
        self.state.set_text(state_map[result['status']])
        if not ok:
            self.state.add_css_class('warning')
        self.policy.set_text(tr('ana.policy_ok' if ok else 'ana.policy_none'))
        self.disk.set_text(tr('ana.disk_ok', writes=host['disk']['writes']) if ok else tr('ana.disk_incomplete'))
        if ok and 'guest_mib' in host:
            self.values[0].set_text(f"{host['guest_mib']} MiB  ·  1 vCPU")
        if ok and 'netsim' in host:
            ns = host['netsim']
            self.net_status.set_text(
                tr('ana.netsim_result', dns=ns['dns'], http=ns['http'], blocked=ns['blocked_ext'], peak=ns['peak_bytes']/1048576)
            )
        else:
            self.update_net_mode()
        self.values[1].set_text(f"{host['worker_peak_bytes']/1048576:.2f} MiB" if ok else tr('ana.unverified'))
        ev_count = len(result['guest']['events'])
        self.values[2].set_text(f'{ev_count} / {ev_count}' if ok else tr('ana.events_missing'))
        self.values[3].set_text(tr('ana.disposed_ok' if host['disposal']=='confirmed' else 'ana.disposed_no'))
        self.tree.set_text(
            f"init  [1]\n  └─ {result['guest']['processes'][1]['name']}  [{result['guest']['processes'][1]['pid']}]  {tr('ana.tree.exit')}"
            if ok else tr('ana.tree.unknown')
        )
        self.reset_rows(result['guest']['events'])
        self.reason.set_text(result['assessment']['reason'])
        try:
            self.location.set_text(str(save(result)))
            self.copy.set_sensitive(True)
        except OSError:
            self.location.set_text(tr('ana.loc.save_err'))
        self.refresh_security_bar()


def main():
    app = Gtk.Application(application_id='local.myvm.VmAnalysis', flags=Gio.ApplicationFlags.NON_UNIQUE)
    app.connect('activate', lambda app: Dashboard(app).present())
    return app.run(sys.argv)


if __name__ == '__main__':
    sys.exit(main())
