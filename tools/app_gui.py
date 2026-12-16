"""Private app library, hosted by Folder. Output is plain text, never markup."""
from pathlib import Path
import hashlib
from gi.repository import Gtk, GLib, Gdk
import apps
import wine_app
from analysis import ROOT
from i18n import tr
from vault import APP
from folder_gui import action, text, row, choose, V, ERRORS


RGB_TABLES=tuple(bytes(((i>>shift)&mask)*255//mask for i in range(256))
                 for shift,mask in ((5,7),(2,7),(0,3)))


class Library(Gtk.Box):
    def __init__(self, folder):
        super().__init__(orientation=V, spacing=10, vexpand=True)
        self.folder = folder
        self.current = None
        top = row(self)
        self.count = text(tr('apps.count', n=0), 'section')
        self.count.set_hexpand(True)
        top.append(self.count)
        self.install = action(top, tr('apps.btn_install'), self.choose_app, 'start')
        self.folder_import = action(top, tr('apps.btn_folder'), self.choose_folder)
        self.folder_import.set_tooltip_text(tr('apps.btn_folder_tip'))
        self.portable = action(top, tr('apps.btn_portable'), self.choose_portable)
        self.portable.set_tooltip_text(tr('apps.btn_portable_tip'))
        self.gui_choice = Gtk.CheckButton(label=tr('apps.chk_x11'))
        top.append(self.gui_choice)
        examples = row(self, gap=8)
        self.examples_label = text(tr('apps.examples_label'), 'sub')
        examples.append(self.examples_label)
        self.counter = action(examples, tr('apps.ex_counter'), lambda _: self.example('카운터.sh'))
        self.journal = action(examples, tr('apps.ex_journal'), lambda _: self.example('기록장.sh'))
        self.calc_btn = action(examples, tr('apps.ex_calc'), lambda _: self.gui_example(tr('apps.ex_calc_name'), 'xcalc'))
        self.edit_btn = action(examples, tr('apps.ex_edit'), lambda _: self.gui_example(tr('apps.ex_edit_name'), 'xedit'))
        self.summary_label = text(tr('apps.summary'))
        self.append(self.summary_label)
        body = row(self, gap=14)
        left = row(body, V)
        left.set_size_request(280, -1)
        left.add_css_class('card')
        self.app_search = Gtk.SearchEntry(placeholder_text=tr('apps.search'))
        self.app_search.connect('changed', lambda _: self.refresh(self.selected()))
        left.append(self.app_search)
        scroll = Gtk.ScrolledWindow(vexpand=True, min_content_height=165)
        self.listing = Gtk.ListBox(selection_mode=Gtk.SelectionMode.SINGLE)
        scroll.set_child(self.listing)
        left.append(scroll)
        self.remove = action(left, tr('apps.btn_remove'), self.uninstall, 'stop')
        right = row(body, V)
        right.set_hexpand(True)
        right.add_css_class('card')
        self.heading = Gtk.Label(xalign=0, ellipsize=3, max_width_chars=40)
        self.heading.add_css_class('section')
        right.append(self.heading)
        self.detail = text('')
        right.append(self.detail)
        self.quota_bar = Gtk.ProgressBar(show_text=True)
        self.quota_bar.set_visible(False)
        right.append(self.quota_bar)
        line = row(right)
        self.input = Gtk.Entry(placeholder_text=tr('apps.input_placeholder'), hexpand=True, max_length=1023)
        self.input.set_enable_undo(False)
        self.input.connect('activate', self.run)
        line.append(self.input)
        self.programs=Gtk.DropDown.new_from_strings([])
        self.programs.set_hexpand(True)
        self.programs.set_tooltip_text(tr('apps.programs_tip'))
        self.programs.set_visible(False)
        self.targets=[]
        line.append(self.programs)
        self.wide=Gtk.CheckButton(label='960×640')
        self.wide.set_tooltip_text(tr('apps.wide_tip'))
        self.wide.set_visible(False)
        line.append(self.wide)
        self.large=Gtk.CheckButton(label=tr('apps.chk_large'))
        self.large.set_tooltip_text(tr('apps.large_tip'))
        self.large.set_visible(False)
        line.append(self.large)
        self.start = action(line, tr('apps.btn_run'), self.run, 'start')
        self.stop = action(line, tr('apps.btn_stop'), self.cancel, 'stop')
        self.stop.set_sensitive(False)
        out = Gtk.ScrolledWindow(vexpand=True)
        self.picture=Gtk.Picture(hexpand=True,vexpand=True,focusable=True,can_shrink=True)
        self.picture.set_content_fit(Gtk.ContentFit.CONTAIN)
        self.picture.set_size_request(480,320)
        self.picture.set_visible(False)
        self.picture.add_css_class('screen')
        self.picture.set_tooltip_text(tr('apps.screen_tip'))
        right.append(self.picture)
        self.pointer_xy = (240, 160)
        click=self.gesture=Gtk.GestureClick(button=1)
        click.connect('pressed',self.click)
        self.picture.add_controller(click)
        rclick=self.right_click=Gtk.GestureClick(button=3)
        rclick.connect('pressed',self.click_right)
        self.picture.add_controller(rclick)
        motion=Gtk.EventControllerMotion()
        motion.connect('motion',self._pointer_moved)
        self.picture.add_controller(motion)
        wheel=self.scroll_ctrl=Gtk.EventControllerScroll(flags=Gtk.EventControllerScrollFlags.VERTICAL)
        wheel.connect('scroll',self._wheel_scrolled)
        self.picture.add_controller(wheel)
        keys=self.keys=Gtk.EventControllerKey()
        keys.connect('key-pressed',self.key)
        self.picture.add_controller(keys)
        self.input_queue=[]
        self.output = Gtk.TextView(editable=False, cursor_visible=False, wrap_mode=Gtk.WrapMode.CHAR)
        self.output.get_buffer().set_enable_undo(False)
        out.set_child(self.output)
        right.append(out)
        self.output_hint = text(tr('apps.output_hint'))
        right.append(self.output_hint)
        self.listing.connect('row-selected', self.select)
        self.listing.connect('row-activated', self.run)
        self.refresh()

    def retranslate(self):
        self.install.set_label(tr('apps.btn_install'))
        self.folder_import.set_label(tr('apps.btn_folder'))
        self.folder_import.set_tooltip_text(tr('apps.btn_folder_tip'))
        self.portable.set_label(tr('apps.btn_portable'))
        self.portable.set_tooltip_text(tr('apps.btn_portable_tip'))
        self.gui_choice.set_label(tr('apps.chk_x11'))
        self.examples_label.set_text(tr('apps.examples_label'))
        self.counter.set_label(tr('apps.ex_counter'))
        self.journal.set_label(tr('apps.ex_journal'))
        self.calc_btn.set_label(tr('apps.ex_calc'))
        self.edit_btn.set_label(tr('apps.ex_edit'))
        self.summary_label.set_text(tr('apps.summary'))
        self.app_search.set_placeholder_text(tr('apps.search'))
        self.remove.set_label(tr('apps.btn_remove'))
        self.input.set_placeholder_text(tr('apps.input_placeholder'))
        self.programs.set_tooltip_text(tr('apps.programs_tip'))
        self.wide.set_tooltip_text(tr('apps.wide_tip'))
        self.large.set_label(tr('apps.chk_large'))
        self.large.set_tooltip_text(tr('apps.large_tip'))
        self.start.set_label(tr('apps.btn_run'))
        self.stop.set_label(tr('apps.btn_stop'))
        self.picture.set_tooltip_text(tr('apps.screen_tip'))
        self.output_hint.set_text(tr('apps.output_hint'))
        if not self.current:
            self.refresh(self.selected())
            self.select()

    def selected(self):
        item = self.listing.get_selected_row()
        return item.filename if item else None

    def refresh(self, prefer=None):
        while child := self.listing.get_first_child():
            self.listing.remove(child)
        items = self.folder.vault.items
        names = sorted((n[len(APP):] for n in items if n.startswith(APP)), key=str.casefold)
        query = self.app_search.get_text().strip().casefold() if hasattr(self, 'app_search') else ''
        self.count.set_text(tr('apps.count', n=len(names)))
        self.counter.set_visible('카운터.sh' not in names)
        self.journal.set_visible('기록장.sh' not in names)
        shown = [n for n in names if not query or query in n.casefold()]
        for name in shown:
            item = Gtk.ListBoxRow()
            item.filename = name
            line = Gtk.Box(spacing=8)
            line.add_css_class('row')
            line.append(Gtk.Image.new_from_icon_name('application-x-executable-symbolic'))
            lbl = Gtk.Label(label=name, xalign=0, hexpand=True, ellipsize=3, max_width_chars=18)
            line.append(lbl)
            badge_text, badge_cls = self._app_badge(name)
            if badge_text:
                b = Gtk.Label(label=badge_text)
                b.add_css_class(badge_cls)
                line.append(b)
            item.set_child(line)
            self.listing.append(item)
            if name == prefer:
                self.listing.select_row(item)
        if shown and not self.selected():
            self.listing.select_row(self.listing.get_row_at_index(0))
        if not shown:
            self.select()

    def _app_badge(self, name):
        if self.folder.vault.key is None:
            return '', ''
        try:
            magic = self.folder.vault.get_app_header(name, 4)
        except ERRORS:
            return '', ''
        if magic == b'WIN2':
            return 'WoW64 384M', 'badge-wow'
        if magic == b'WIN1':
            return 'Wine 168M', 'badge-wine'
        if magic == b'LNX3':
            return 'X11', 'badge-gui'
        if magic in (b'LNX1', b'LNX2'):
            return 'CLI', 'badge-cli'
        return '', ''

    def select(self, *_):
        self.input.set_text('')
        self.targets=[]
        self.wide.set_visible(False)
        self.wide.set_active(False)
        self.large.set_visible(False)
        self.large.set_active(False)
        self.programs.set_model(Gtk.StringList.new([]))
        self.programs.set_visible(False)
        self.input.set_visible(True)
        self.frame_hash=None
        self.picture.set_paintable(None)
        self.picture.set_visible(False)
        self.input_queue.clear()
        self.output.get_buffer().set_text('')
        name = self.selected()
        self.heading.set_text(name or tr('apps.empty_title'))
        self.detail.set_text(tr('apps.empty_detail'))
        self.quota_bar.set_visible(False)
        self.remove.set_sensitive(bool(name))
        self.start.set_sensitive(False)
        self.input.set_sensitive(False)
        if name:
            try:
                raw = self.folder.vault.get_app(name)
                code, state, _ = apps.load_profile(self.folder.vault, name, raw, wine_views=True)
                wine = raw[:4] in (b'WIN1', b'WIN2')
                if wine:
                    is_wow = raw[:4] == b'WIN2'
                    info = wine_app.executable(
                        code, wine_app.WOW_CODE if is_wow else wine_app.CODE, wow=is_wow
                    )
                    self.targets = [''] + wine_app.targets(state, wow=is_wow)
                    labels = [tr('apps.programs_default')] + ['C:/' + p for p in self.targets[1:]]
                    self.programs.set_model(Gtk.StringList.new(labels))
                    self.programs.set_selected(0)
                    self.input.set_visible(False)
                    self.programs.set_visible(True)
                    self.wide.set_visible(True)
                    self.large.set_visible(not is_wow)
                    kind_label = (
                        info['type'] if info['kind'] == 4
                        else (tr('apps.detail_wine_large') if is_wow else info['type'])
                    )
                    quota_bytes = wine_app.WOW_STATE if is_wow else wine_app.STATE
                    quota_label = '64 MiB' if is_wow else '5 MiB'
                    self.detail.set_text(
                        tr('apps.detail_wine', kind=kind_label, code=len(code), state=len(state), quota=quota_label)
                    )
                    frac = min(1.0, len(state) / quota_bytes)
                    self.quota_bar.set_fraction(frac)
                    self.quota_bar.set_text(f'{frac * 100:.1f}%')
                    self.quota_bar.set_visible(True)
                else:
                    gui = raw.startswith(b'LNX3')
                    kind = apps.describe(code, 1048576 if gui else 65536)['type']
                    quota_bytes = apps.GUI_STATE if gui else apps.MAX_STATE
                    self.detail.set_text(
                        tr('apps.detail_linux', kind=kind, code=len(code), files=apps.validate(state, gui), state=len(state))
                    )
                    frac = min(1.0, len(state) / quota_bytes)
                    self.quota_bar.set_fraction(frac)
                    self.quota_bar.set_text(f'{frac * 100:.1f}%')
                    self.quota_bar.set_visible(True)
                self.start.set_sensitive(True)
                self.input.set_sensitive(not wine)
            except ERRORS:
                self.detail.set_text(tr('apps.detail_corrupt'))
                self.quota_bar.set_visible(False)

    def gui_example(self, name, command):
        if self.current:
            return
        code = b'#!/bin/sh\nexec /usr/bin/' + command.encode() + b' -geometry 470x300+0+0\n'
        try:
            apps.install(self.folder.vault, name, code, gui=True)
        except ERRORS:
            self.folder.message.set_text(tr('apps.gui_ex_err'))
            return
        self.refresh(name)
        self.folder.message.set_text(tr('apps.gui_ex_ok'))

    def _map_point(self, x, y):
        w, h = self.picture.get_width(), self.picture.get_height()
        scale = min(w / 480, h / 320)
        if scale <= 0:
            return None
        px = int((x - (w - 480 * scale) / 2) / scale)
        py = int((y - (h - 320 * scale) / 2) / scale)
        if 0 <= px < 480 and 0 <= py < 320:
            return px, py
        return None

    def _pointer_moved(self, _ctrl, x, y):
        pt = self._map_point(x, y)
        if pt is not None:
            self.pointer_xy = pt

    def _queue_pointer_event(self, kind, px, py):
        if self.current and self.current.gui and len(self.input_queue) < 32:
            self.picture.grab_focus()
            self.pointer_xy = (px, py)
            self.input_queue.append((kind | (px << 8) | (py << 17)).to_bytes(4, 'little'))

    def click(self, gesture, count, x, y):
        pt = self._map_point(x, y)
        if pt is not None:
            self._queue_pointer_event(1, pt[0], pt[1])

    def click_right(self, gesture, count, x, y):
        pt = self._map_point(x, y)
        if pt is not None:
            self._queue_pointer_event(3, pt[0], pt[1])

    def _wheel_scrolled(self, _ctrl, _dx, dy):
        if not self.current or not self.current.gui or dy == 0:
            return False
        px, py = self.pointer_xy
        self._queue_pointer_event(4 if dy < 0 else 5, px, py)
        return True

    def key(self, controller, keyval, code, modifiers):
        if not self.current or not self.current.gui or len(self.input_queue) >= 32:
            return False
        blocked = Gdk.ModifierType.CONTROL_MASK | Gdk.ModifierType.ALT_MASK | Gdk.ModifierType.SUPER_MASK
        if modifiers & blocked:
            return False
        if 32 <= keyval <= 126 or keyval in (0xff08, 0xff09, 0xff0d, 0xff1b, 0xffff) or 0xff50 <= keyval <= 0xff57:
            self.input_queue.append((2 | (keyval << 8)).to_bytes(4, 'little'))
            return True
        return False

    def example(self, name):
        self.install_path(ROOT/'guest/apps'/name)

    def install_path(self, path):
        if self.current or not path:
            return
        try:
            apps.install_path(self.folder.vault, path,gui=self.gui_choice.get_active())
        except ERRORS:
            self.folder.message.set_text(tr('apps.install_err'))
            return
        self.refresh(Path(path).name)
        self.folder.message.set_text(tr('apps.install_exe_ok' if self.targets else 'apps.install_ok'))

    def choose_app(self, _):
        epoch = self.folder.epoch
        choose(self.folder.window, tr('apps.choose_app'), lambda path:
               self.install_path(path) if epoch == self.folder.epoch else None)

    def install_portable(self, paths):
        if self.current or self.folder.vault.key is None:return
        try:
            wine_app.install_files(self.folder.vault,paths,wow=True)
        except ERRORS:
            self.folder.message.set_text(tr('apps.portable_err'))
            return
        name=next(Path(p).name for p in paths if Path(p).suffix.lower()=='.exe')
        self.refresh(name)
        self.folder.message.set_text(tr('apps.portable_ok', n=len(paths)))

    def install_folder(self, folder_path, main_name=None):
        if self.current or self.folder.vault.key is None or not folder_path:
            return
        try:
            res = wine_app.install_folder(self.folder.vault, folder_path, main_name=main_name, wow=True)
        except ERRORS:
            self.folder.message.set_text(tr('apps.folder_err'))
            return
        self.refresh(res['name'])
        mode = tr('apps.mode_wow' if res['wow'] else 'apps.mode_wine')
        self.folder.message.set_text(tr('apps.folder_ok', files=res['files'], dirs=res['dirs'], mode=mode))

    def choose_folder(self, _):
        epoch = self.folder.epoch
        picker = Gtk.FileChooserNative.new(
            tr('apps.choose_folder'),
            self.folder.window,
            Gtk.FileChooserAction.SELECT_FOLDER,
            tr('apps.btn_folder'),
            tr('dlg.cancel'),
        )
        picker.set_modal(True)
        def respond(dialog, result):
            selected = dialog.get_file() if result == Gtk.ResponseType.ACCEPT else None
            dialog.destroy()
            if not selected or epoch != self.folder.epoch:
                return
            folder_path = selected.get_path()
            if not folder_path:
                return
            try:
                exes = wine_app.scan_folder_exes(folder_path)
            except ERRORS:
                self.folder.message.set_text(tr('apps.folder_read_err'))
                return
            if not exes:
                self.folder.message.set_text(tr('apps.folder_no_exe'))
                return
            if len(exes) == 1:
                self.install_folder(folder_path, main_name=exes[0])
                return
            # Multiple top-level EXEs: let the user choose which one is the main launcher.
            dlg = Gtk.Window(transient_for=self.folder.window, modal=True, title=tr('apps.pick_exe_title'), default_width=380)
            box = Gtk.Box(orientation=V, spacing=12, margin_start=18, margin_end=18, margin_top=16, margin_bottom=16)
            dlg.set_child(box)
            box.append(text(tr('apps.pick_exe_desc'), 'sub'))
            dd = Gtk.DropDown.new_from_strings(exes)
            dd.set_selected(0)
            box.append(dd)
            btns = row(box, gap=8)
            def confirm(_):
                chosen = exes[dd.get_selected()]
                dlg.destroy()
                if epoch == self.folder.epoch:
                    self.install_folder(folder_path, main_name=chosen)
            action(btns, tr('dlg.import'), confirm, 'start')
            action(btns, tr('dlg.cancel'), lambda _: dlg.destroy())
            dlg.present()
        picker.connect('response', respond)
        picker.show()

    def choose_portable(self, _):
        epoch=self.folder.epoch
        picker=Gtk.FileChooserNative.new(tr('apps.choose_portable'), self.folder.window,
                                         Gtk.FileChooserAction.OPEN, tr('apps.choose_portable_btn'), tr('dlg.cancel'))
        picker.set_select_multiple(True)
        picker.set_modal(True)
        def respond(dialog,result):
            try:
                if result!=Gtk.ResponseType.ACCEPT or epoch!=self.folder.epoch:return
                files=dialog.get_files()
                count=files.get_n_items()
                self.install_portable([files.get_item(i).get_path() for i in range(count)] if 2<=count<=wine_app.WOW_MAX_FILES else [])
            finally:
                dialog.destroy()
        picker.connect('response',respond)
        picker.show()

    def uninstall(self, _):
        epoch, name = self.folder.epoch, self.selected()
        dlg = Gtk.MessageDialog(transient_for=self.folder.window, modal=True,
                                text=tr('apps.remove_title'),
                                secondary_text=tr('apps.remove_sub'))
        dlg.add_button(tr('dlg.cancel'), Gtk.ResponseType.CANCEL)
        dlg.add_button(tr('dlg.delete'), Gtk.ResponseType.OK)
        def respond(obj, result):
            obj.destroy()
            if result == Gtk.ResponseType.OK and epoch == self.folder.epoch and not self.current:
                self.folder.attempt(lambda: self.folder.vault.remove(APP+name), tr('apps.remove_ok'))
        dlg.connect('response', respond)
        dlg.present()

    def busy(self, value):
        for widget in (self.listing, self.install, self.folder_import, self.portable, self.counter, self.journal, self.folder.files_tab,
                       self.folder.window.temporary, self.folder.unlock, self.folder.security_btn):
            widget.set_sensitive(not value)
        self.programs.set_sensitive(not value)
        self.wide.set_sensitive(not value)
        self.large.set_sensitive(not value)
        self.stop.set_sensitive(value)
        if value:
            for widget in (self.start, self.remove, self.input):
                widget.set_sensitive(False)

    def run(self, *_):
        if self.current or not self.start.get_sensitive() or self.folder.window.session:
            return
        line = self.input.get_text()
        self.input.set_text('')
        self.output.get_buffer().set_text('')
        try:
            target=self.targets[self.programs.get_selected()] if self.targets else ''
            self.current = apps.AppRun(self.folder.vault, self.selected(), line+'\n' if line else '',target=target,wide=self.wide.get_active(),wow=self.large.get_active())
        except ERRORS:
            self.folder.message.set_text(tr('apps.run_err'))
            return
        self.picture.set_visible(self.current.gui)
        if self.current.gui:self.picture.grab_focus()
        self.busy(True)
        prefix = tr('apps.running_wow' if self.current.wow else 'apps.running_wine' if self.current.wine else 'apps.running_linux')
        self.folder.message.set_text(prefix + tr('apps.running_suffix'))
        GLib.timeout_add(30, self.tick)

    def cancel(self, *_):
        if self.current:
            self.current.session.stop()
            self.stop.set_sensitive(False)

    def tick(self):
        if self.current.session.process.poll() is None:
            if self.current.gui and not self.current.session.stopping:
                try:
                    pixels=self.current.session.frame()
                    # Drain bounded result chunks without one GTK timer tick per 64 KiB.
                    if self.current.wine and not pixels and self.current.session.expected_size:
                        for _ in range(64 if self.current.wow else 16):
                            previous=len(self.current.session.parts)
                            if self.current.session.app_reply is not None:break
                            self.current.session.frame()
                            if previous==len(self.current.session.parts):break
                    if pixels:
                        # Idle desktop frames still need a reply, but no new GPU texture.
                        digest=hashlib.sha256(pixels).digest()
                        if self.frame_hash!=digest:
                            data=bytearray(len(pixels)*3)
                            for i,t in enumerate(RGB_TABLES):data[i::3]=pixels.translate(t)
                            texture=Gdk.MemoryTexture.new(480,320,Gdk.MemoryFormat.R8G8B8,GLib.Bytes.new(bytes(data)),480*3)
                            self.picture.set_paintable(texture)
                            self.frame_hash=digest
                        self.current.session.send(self.input_queue.pop(0) if self.input_queue else bytes(4))
                except (OSError,ValueError,GLib.Error):self.cancel()
            return True
        folder = self.folder
        stopped = self.current.session.stopping
        try:
            result = self.current.finish(folder.vault)
        except ERRORS:
            result = None
        self.current = None
        self.busy(False)
        self.select()
        if folder.vault.key is not None:
            if result:
                self.output.get_buffer().set_text(result['output'])
                if result['success']:
                    status = tr('apps.finish_ok', state=result['state_bytes'])
                else:
                    reason = tr('apps.finish_sig', sig=result['signal']) if result['signal'] else tr('apps.finish_code', code=result['exit_code'])
                    status = reason + tr('apps.finish_discard')
                if result['success'] and len(self.targets)>1:
                    status += tr('apps.finish_pick')
                folder.message.set_text(status + tr('apps.finish_stats', ms=result['elapsed_ms'], peak=result['peak']/1048576))
            else:
                folder.message.set_text(tr('apps.finish_stopped' if stopped else 'apps.finish_failed'))
        if folder.window.closing:
            folder.window.close()
        elif hasattr(folder.window, 'refresh_security_bar'):
            folder.window.refresh_security_bar()
        return False
