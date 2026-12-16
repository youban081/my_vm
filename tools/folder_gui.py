"""Private desktop mode. No file handlers or host program launchers."""
import time
from gi.repository import Gtk, Gdk, GLib
import wine_app
from i18n import tr
from ui_theme import H, V, action, box, choose_file as choose, fmt_size as _fmt_size, label
from vault import APP, Vault, InvalidTag, HOME, INDEX, CHUNK
from analysis import describe


ERRORS = (OSError, ValueError, InvalidTag, KeyError, TypeError)
IDLE = 180
IDLE_OPTIONS = (60, 180, 300, 600)


def text(value, style='sub'):
    return label(value, style, wrap=True)


def row(parent, direction=H, gap=10):
    return box(parent, direction, gap)


def password_strength(pw):
    """Advisory strength hint for 12..256 char passwords (never blocks valid length)."""
    n = len(pw)
    if n == 0:
        return '', ''
    if n < 12:
        return tr('vault.pw_strength_short', n=n), 'strength-weak'
    classes = sum((
        any(c.islower() for c in pw),
        any(c.isupper() for c in pw),
        any(c.isdigit() for c in pw),
        any(not c.isalnum() for c in pw),
    ))
    if n >= 16 and classes >= 3 or n >= 20 and classes >= 2:
        return tr('vault.pw_strength_strong', n=n), 'strength-strong'
    if n >= 12 and classes >= 2:
        return tr('vault.pw_strength_fair', n=n), 'strength-fair'
    return tr('vault.pw_strength_weak', n=n), 'strength-weak'


class Folder(Gtk.Box):
    def __init__(self, window, directory=HOME):
        super().__init__(orientation=V, spacing=14, margin_start=26, margin_end=26,
                         margin_top=20, margin_bottom=22)
        self.window = window
        self.vault = Vault(directory)
        self.epoch = 0
        self.idle_seconds = IDLE
        self.failed_attempts = 0
        self.backoff_until = 0.0
        self.sec_dialog = None
        self.sec_pw_entries = ()
        self.touch()
        self.gate = row(self, V, 14)
        self.gate.set_valign(Gtk.Align.CENTER)
        self.gate.set_vexpand(True)
        self.gate.set_halign(Gtk.Align.CENTER)
        self.gate.set_size_request(450, -1)
        self.gate.add_css_class('gate-card')
        emblem = Gtk.Image.new_from_icon_name('changes-prevent-symbolic')
        emblem.set_pixel_size(36)
        emblem.set_halign(Gtk.Align.START)
        self.gate.append(emblem)
        self.heading = text('', 'title')
        self.gate.append(self.heading)
        self.gate_desc = text(tr('vault.desc'))
        self.gate.append(self.gate_desc)
        self.pw_label = text(tr('vault.pw_label'))
        self.gate.append(self.pw_label)
        self.password = Gtk.PasswordEntry(show_peek_icon=True)
        self.gate.append(self.password)
        self.strength = text('', 'sub')
        self.gate.append(self.strength)
        self.password.connect('changed', self._update_strength)
        self.again_label = text(tr('vault.pw_again'))
        self.gate.append(self.again_label)
        self.again = Gtk.PasswordEntry(show_peek_icon=True)
        self.gate.append(self.again)
        self.unlock = action(self.gate, '', self.open, 'start')
        self.password.connect('activate', lambda _: self.again.grab_focus() if self.creating else self.open(None))
        self.again.connect('activate', self.open)
        self.content = row(self,V,12)
        self.content.set_vexpand(True)
        title = row(self.content)
        self.files_tab = action(title, tr('vault.tab_files'), lambda _: self.tab(False))
        self.apps_tab = action(title, tr('vault.tab_apps'), lambda _: self.tab(True))
        self.count = text('', 'section')
        self.count.set_hexpand(True)
        title.append(self.count)
        self.add = action(title, tr('vault.btn_import'), self.import_dialog, 'start')
        self.new = action(title, tr('vault.btn_new_note'), lambda _: self.edit())
        self.security_btn = action(title, tr('vault.btn_security'), lambda _: self.open_security_dialog())
        self.security_btn.set_tooltip_text(tr('vault.btn_security_tip'))
        self.lock_btn = action(title, tr('vault.btn_lock'), lambda _: self.lock())
        self.lock_btn.set_tooltip_text(tr('vault.btn_lock_tip'))
        from app_gui import Library
        self.apps = Library(self)
        self.content.append(self.apps)
        self.file_panel = row(self.content, V, 10)
        self.file_panel.set_vexpand(True)
        info_row = row(self.file_panel, H, 10)
        self.idle_label = text(tr('vault.idle_banner', mm=self.idle_seconds // 60, ss=self.idle_seconds % 60))
        self.idle_label.set_hexpand(True)
        info_row.append(self.idle_label)
        panels = row(self.file_panel, H, 14)
        panels.set_vexpand(True)
        self.library = row(panels,V,10)
        self.library.set_hexpand(True)
        self.library.add_css_class('card')
        self.file_search = Gtk.SearchEntry(placeholder_text=tr('vault.search_files'))
        self.file_search.connect('changed', lambda _: self.refresh())
        self.library.append(self.file_search)
        scroll = Gtk.ScrolledWindow(vexpand=True, min_content_height=200)
        self.library.append(scroll)
        self.files = Gtk.ListBox(selection_mode=Gtk.SelectionMode.SINGLE)
        self.files.connect('row-activated', self._row_activated)
        scroll.set_child(self.files)
        bottom = row(self.library)
        self.view = action(bottom, tr('vault.btn_open_note'), lambda _:self.edit(self.selected()))
        self.install_button = action(bottom, tr('vault.btn_install_app'), self.install_copy)
        self.install_button.set_tooltip_text(tr('vault.btn_install_app_tip'))
        self.analyze_button = action(bottom, tr('vault.btn_analyze_copy'), self.stage_copy)
        self.analyze_button.set_tooltip_text(tr('vault.btn_analyze_copy_tip'))
        self.export_button = action(bottom, tr('vault.btn_export'), self.export_dialog)
        self.delete_button = action(bottom, tr('vault.btn_delete'), self.delete, 'stop')
        self.editor = row(panels,V,9)
        self.editor.add_css_class('card')
        self.editor.set_hexpand(True)
        self.editor.set_size_request(315,-1)
        self.note_title_label = text(tr('vault.note_title'), 'section')
        self.editor.append(self.note_title_label)
        self.note_name = Gtk.Entry(placeholder_text=tr('vault.note_placeholder'))
        self.editor.append(self.note_name)
        self.note = Gtk.TextView(wrap_mode=Gtk.WrapMode.WORD_CHAR, vexpand=True)
        self.note.get_buffer().set_enable_undo(False)
        scroll_note = Gtk.ScrolledWindow(vexpand=True)
        scroll_note.set_child(self.note)
        self.editor.append(scroll_note)
        self.note_hint_label = text(tr('vault.note_hint'))
        self.editor.append(self.note_hint_label)
        buttons = row(self.editor)
        self.save = action(buttons, tr('vault.btn_save_note'), self.save_note, 'start')
        self.close_note_btn = action(buttons, tr('dlg.close'), lambda _:self.clear_note())
        self.files.connect('row-selected', self.selection_changed)
        self.message = text('', 'status-strip')
        self.message.set_visible(False)
        self.message.connect('notify::label', lambda w, _: w.set_visible(bool(w.get_text())))
        self.append(self.message)
        shortcuts = Gtk.EventControllerKey()
        shortcuts.connect('key-pressed', self._shortcut)
        self.add_controller(shortcuts)
        self.lock()
        GLib.timeout_add_seconds(1, self.timeout)

    def retranslate(self):
        self.heading.set_text(tr('vault.create_title' if self.creating else 'vault.unlock_title'))
        self.gate_desc.set_text(tr('vault.desc'))
        self.pw_label.set_text(tr('vault.pw_label'))
        self.again_label.set_text(tr('vault.pw_again'))
        self._update_strength()
        if self.backoff_until <= time.monotonic():
            self.unlock.set_label(tr('vault.create_btn' if self.creating else 'vault.unlock_btn'))
        self.files_tab.set_label(tr('vault.tab_files'))
        self.apps_tab.set_label(tr('vault.tab_apps'))
        self.add.set_label(tr('vault.btn_import'))
        self.new.set_label(tr('vault.btn_new_note'))
        self.security_btn.set_label(tr('vault.btn_security'))
        self.security_btn.set_tooltip_text(tr('vault.btn_security_tip'))
        self.lock_btn.set_label(tr('vault.btn_lock'))
        self.lock_btn.set_tooltip_text(tr('vault.btn_lock_tip'))
        self.file_search.set_placeholder_text(tr('vault.search_files'))
        self.view.set_label(tr('vault.btn_open_note'))
        self.install_button.set_label(tr('vault.btn_install_app'))
        self.install_button.set_tooltip_text(tr('vault.btn_install_app_tip'))
        self.analyze_button.set_label(tr('vault.btn_analyze_copy'))
        self.analyze_button.set_tooltip_text(tr('vault.btn_analyze_copy_tip'))
        self.export_button.set_label(tr('vault.btn_export'))
        self.delete_button.set_label(tr('vault.btn_delete'))
        self.note_title_label.set_text(tr('vault.note_title'))
        self.note_name.set_placeholder_text(tr('vault.note_placeholder'))
        self.note_hint_label.set_text(tr('vault.note_hint'))
        self.save.set_label(tr('vault.btn_save_note'))
        self.close_note_btn.set_label(tr('dlg.close'))
        elapsed = time.monotonic() - self.last_input
        rem = max(0, int(self.idle_seconds - elapsed))
        self.idle_label.set_text(tr('vault.idle_banner', mm=rem // 60, ss=rem % 60))
        self.refresh()
        if hasattr(self.apps, 'retranslate'):
            self.apps.retranslate()

    def _shortcut(self, _ctrl, keyval, _code, state):
        if self.vault.key is None:
            return False
        if state & Gdk.ModifierType.CONTROL_MASK:
            if keyval in (Gdk.KEY_l, Gdk.KEY_L) and not self.apps.current:
                self.lock()
                self.message.set_text(tr('vault.locked_shortcut'))
                return True
            if keyval in (Gdk.KEY_f, Gdk.KEY_F):
                if self.apps.get_visible() and hasattr(self.apps, 'app_search'):
                    self.apps.app_search.grab_focus()
                else:
                    self.file_search.grab_focus()
                return True
        return False

    def _update_strength(self, *_):
        if not getattr(self, 'creating', False):
            self.strength.set_visible(False)
            return
        msg, cls = password_strength(self.password.get_text())
        for old in ('strength-weak', 'strength-fair', 'strength-strong'):
            self.strength.remove_css_class(old)
        if cls:
            self.strength.add_css_class(cls)
        self.strength.set_text(msg)
        self.strength.set_visible(bool(msg))

    def _row_activated(self, _box, item):
        if item and getattr(item, 'filename', None):
            name = item.filename
            if name in self.vault.items and name.endswith('.txt') and self.vault.items[name][2] <= CHUNK:
                self.edit(name)

    def tab(self, apps, prefer=None):
        if not apps and self.apps.current:
            return
        self.apps.set_visible(apps)
        if apps:
            self.apps.refresh(prefer)
        else:
            self.selection_changed()
        self.file_panel.set_visible(not apps)
        self.files_tab.set_sensitive(apps)
        self.apps_tab.set_sensitive(not apps)
        self.files_tab.remove_css_class('tab-active')
        self.apps_tab.remove_css_class('tab-active')
        (self.apps_tab if apps else self.files_tab).add_css_class('tab-active')
        for widget in (self.add, self.new, self.count):
            widget.set_visible(not apps)
        self.message.set_text('')

    def touch(self, *_):
        self.last_input = time.monotonic()
        return False

    def timeout(self):
        now = time.monotonic()
        if self.backoff_until > now:
            rem = int(self.backoff_until - now + 0.99)
            self.unlock.set_sensitive(False)
            self.unlock.set_label(tr('vault.wait_btn', sec=rem))
        elif self.backoff_until > 0:
            self.backoff_until = 0.0
            self.unlock.set_sensitive(True)
            self.unlock.set_label(tr('vault.create_btn' if self.creating else 'vault.unlock_btn'))
        elapsed = now - self.last_input
        if self.vault.key is not None:
            rem = max(0, int(self.idle_seconds - elapsed))
            self.idle_label.set_text(tr('vault.idle_banner', mm=rem // 60, ss=rem % 60))
        if elapsed >= self.idle_seconds and (self.vault.key is not None
                or self.password.get_text() or self.again.get_text()):
            mins = self.idle_seconds // 60
            self.lock()
            self.message.set_text(tr('vault.locked_idle', mins=mins))
        return True

    def clear_note(self):
        self.editor.set_visible(False)
        self.note_name.set_text('')
        self.note.get_buffer().set_text('')
        self.editing = None

    def _close_security_dialog(self):
        entries, self.sec_pw_entries = self.sec_pw_entries, ()
        for entry in entries:
            entry.set_text('')
        dlg, self.sec_dialog = self.sec_dialog, None
        if dlg is not None:
            dlg.destroy()

    def lock(self):
        self.epoch += 1
        self._close_security_dialog()
        self.apps.cancel()
        self.vault.lock()
        self.clear_note()
        self.password.set_text('')
        self.again.set_text('')
        self.file_search.set_text('')
        if hasattr(self.apps, 'app_search'):
            self.apps.app_search.set_text('')
        now = time.monotonic()
        if self.backoff_until <= now:
            self.backoff_until = 0.0
            self.failed_attempts = 0
        self.content.set_visible(False)
        self.tab(False)
        self.creating = not (self.vault.path/INDEX).exists()
        self.heading.set_text(tr('vault.create_title' if self.creating else 'vault.unlock_title'))
        if self.backoff_until > now:
            rem = int(self.backoff_until - now + 0.99)
            self.unlock.set_sensitive(False)
            self.unlock.set_label(tr('vault.wait_btn', sec=rem))
        else:
            self.unlock.set_sensitive(True)
            self.unlock.set_label(tr('vault.create_btn' if self.creating else 'vault.unlock_btn'))
        self.again_label.set_visible(self.creating)
        self.again.set_visible(self.creating)
        self.strength.set_visible(False)
        self.gate.set_visible(True)
        self.message.set_text('')
        self.refresh()
        if hasattr(self.window, 'refresh_security_bar'):
            self.window.refresh_security_bar()

    def open(self, _):
        if self.apps.current:
            return
        if time.monotonic() < self.backoff_until:
            return
        self.tab(False)
        value = self.password.get_text()
        confirm = self.again.get_text()
        self.password.set_text('')
        self.again.set_text('')
        self.strength.set_visible(False)
        if self.creating and value!=confirm:
            self.message.set_text(tr('vault.pw_mismatch'))
            return
        try:
            self.vault.unlock(value, create=self.creating)
        except ERRORS:
            self.failed_attempts += 1
            if not self.creating:
                delay = min(8, 1 << min(self.failed_attempts - 1, 3))
                self.backoff_until = time.monotonic() + delay
                self.unlock.set_sensitive(False)
                self.message.set_text(tr('vault.err_unlock', delay=delay))
            else:
                self.message.set_text(tr('vault.err_create'))
            return
        self.failed_attempts = 0
        self.backoff_until = 0.0
        self.touch()
        self.gate.set_visible(False)
        self.content.set_visible(True)
        self.refresh()
        if hasattr(self.window, 'refresh_security_bar'):
            self.window.refresh_security_bar()
        self.message.set_text(tr('vault.unlocked_msg'))

    def open_security_dialog(self):
        if self.vault.key is None or self.apps.current:
            return
        self._close_security_dialog()
        epoch = self.epoch
        dlg = Gtk.Window(transient_for=self.window, modal=True, title=tr('sec_dlg.title'), default_width=470)
        dlg_activity = Gtk.EventControllerLegacy()
        dlg_activity.set_propagation_phase(Gtk.PropagationPhase.CAPTURE)
        dlg_activity.connect('event', self.touch)
        dlg.add_controller(dlg_activity)
        box = Gtk.Box(orientation=V, spacing=12, margin_start=20, margin_end=20, margin_top=18, margin_bottom=18)
        dlg.set_child(box)
        st = self.vault.security_status()
        status_card = row(box, V, 6)
        status_card.add_css_class('card')
        status_card.append(text(tr('sec_dlg.attest_title'), 'section'))
        attest_lines = [
            tr('sec_dlg.attest_line1', fmt=st['format'], items=st['item_count'], files=st['file_count'], apps=st['app_count']),
            tr('sec_dlg.attest_line2', size=_fmt_size(st['total_bytes']),
               zero=tr('sec_dlg.zero_yes' if st['python_holds_zero_item_keys'] else 'sec_dlg.zero_no')),
        ]
        if st['custody_pid']:
            attest_lines.append(
                tr('sec_dlg.attest_line3', pid=st['custody_pid'], seccomp=st['seccomp'], nnp=st['no_new_privs'], vmlck=st['vm_lock_kib'])
            )
        status_card.append(text('\n'.join(attest_lines), 'time'))

        idle_card = row(box, H, 10)
        idle_card.add_css_class('card')
        idle_lbl = text(tr('sec_dlg.idle_title'), 'section')
        idle_lbl.set_hexpand(True)
        idle_card.append(idle_lbl)
        idle_labels = [tr('sec_dlg.minutes', m=s // 60) for s in IDLE_OPTIONS]
        idle_dd = Gtk.DropDown.new_from_strings(idle_labels)
        idle_dd.set_selected(IDLE_OPTIONS.index(self.idle_seconds) if self.idle_seconds in IDLE_OPTIONS else 1)
        def on_idle(_dd, _pspec):
            self.idle_seconds = IDLE_OPTIONS[idle_dd.get_selected()]
            self.touch()
        idle_dd.connect('notify::selected', on_idle)
        idle_card.append(idle_dd)

        pw_card = row(box, V, 8)
        pw_card.add_css_class('card')
        pw_card.append(text(tr('sec_dlg.pw_title'), 'section'))
        pw_card.append(text(tr('sec_dlg.pw_desc')))
        cur_entry = Gtk.PasswordEntry(show_peek_icon=True, placeholder_text=tr('sec_dlg.pw_cur'))
        new_entry = Gtk.PasswordEntry(show_peek_icon=True, placeholder_text=tr('sec_dlg.pw_new'))
        cfm_entry = Gtk.PasswordEntry(show_peek_icon=True, placeholder_text=tr('sec_dlg.pw_cfm'))
        new_str = text('', 'sub')
        pw_status = text('', 'sub')
        pw_card.append(cur_entry)
        pw_card.append(new_entry)
        pw_card.append(new_str)
        pw_card.append(cfm_entry)
        pw_card.append(pw_status)

        def on_new_changed(*_):
            msg, cls = password_strength(new_entry.get_text())
            for old in ('strength-weak', 'strength-fair', 'strength-strong'):
                new_str.remove_css_class(old)
            if cls:
                new_str.add_css_class(cls)
            new_str.set_text(msg)
        new_entry.connect('changed', on_new_changed)

        btns = row(box, H, 8)
        change_btn = action(btns, tr('sec_dlg.pw_btn'), lambda _: do_change(), 'start')
        change_btn.set_sensitive(self.vault.version == 2)
        action(btns, tr('dlg.close'), lambda _: dlg.destroy())

        def do_change():
            if epoch != self.epoch or self.vault.key is None:
                dlg.destroy()
                return
            old_pw = cur_entry.get_text()
            new_pw = new_entry.get_text()
            cfm_pw = cfm_entry.get_text()
            cur_entry.set_text('')
            new_entry.set_text('')
            cfm_entry.set_text('')
            new_str.set_text('')
            if new_pw != cfm_pw:
                pw_status.set_text(tr('sec_dlg.pw_mismatch'))
                return
            try:
                self.vault.change_password(old_pw, new_pw)
            except InvalidTag:
                pw_status.set_text(tr('sec_dlg.pw_wrong'))
                return
            except ERRORS:
                pw_status.set_text(tr('sec_dlg.pw_err'))
                return
            self.message.set_text(tr('sec_dlg.pw_ok'))
            dlg.destroy()

        self.sec_dialog = dlg
        self.sec_pw_entries = (cur_entry, new_entry, cfm_entry)

        def _on_destroy(_):
            for entry in (cur_entry, new_entry, cfm_entry):
                entry.set_text('')
            if self.sec_dialog is dlg:
                self.sec_dialog = None
                self.sec_pw_entries = ()

        dlg.connect('destroy', _on_destroy)
        dlg.present()
        return dlg

    def selected(self):
        selected = self.files.get_selected_row()
        return selected.filename if selected else None

    def selection_changed(self, *_):
        name = self.selected()
        self.view.set_sensitive(bool(name in self.vault.items and name.endswith('.txt') and self.vault.items[name][2]<=CHUNK))
        self.analyze_button.set_sensitive(bool(name in self.vault.items and 10 <= self.vault.items[name][2] <= CHUNK))
        exe=bool(name and name.lower().endswith('.exe'))
        if exe:self.analyze_button.set_sensitive(False)
        self.install_button.set_sensitive(bool(name in self.vault.items and APP+name not in self.vault.items
            and 10<=self.vault.items[name][2]<=(wine_app.WOW_CODE if exe else CHUNK)))
        self.export_button.set_sensitive(bool(name))
        self.delete_button.set_sensitive(bool(name))

    def refresh(self):
        while child := self.files.get_first_child():
            self.files.remove(child)
        if self.vault.key is None or self.apps.get_visible():
            self.apps.refresh()
        items = {k:v for k,v in self.vault.items.items() if not k.startswith(APP)}
        query = self.file_search.get_text().strip().casefold()
        total_bytes = sum(v[2] for v in items.values())
        shown = [name for name in sorted(items, key=str.casefold) if not query or query in name.casefold()]
        for name in shown:
            item = Gtk.ListBoxRow()
            item.filename = name
            line = Gtk.Box(spacing=12)
            line.add_css_class('row')
            line.append(Gtk.Image.new_from_icon_name('text-x-generic-symbolic' if name.endswith('.txt') else 'folder-documents-symbolic'))
            title = Gtk.Label(label=name,xalign=0,hexpand=True,ellipsize=3,max_width_chars=38)
            line.append(title)
            line.append(text(_fmt_size(items[name][2]),'time'))
            item.set_child(line)
            self.files.append(item)
        if items:
            self.count.set_text(tr('vault.count_items', n=len(items), size=_fmt_size(total_bytes)))
        else:
            self.count.set_text(tr('vault.count_empty'))
        self.selection_changed()

    def attempt(self, fn, success):
        try:
            fn()
        except ERRORS:
            self.message.set_text(tr('vault.err_op'))
            return False
        self.message.set_text(success)
        self.refresh()
        return True

    def import_dialog(self, _):
        epoch = self.epoch
        def load(path):
            if epoch == self.epoch:
                self.attempt(lambda:self.vault.add(path), tr('vault.import_ok'))
        choose(self.window, tr('vault.import_title'), load)

    def install_copy(self, _):
        from apps import install
        name = self.selected()
        try:
            exe=name.lower().endswith('.exe')
            install(self.vault,name,self.vault.read_small(name,limit=wine_app.WOW_CODE if exe else CHUNK),wine=exe)
        except ERRORS:
            self.message.set_text(tr('vault.install_copy_err'))
            return
        self.selection_changed()
        self.tab(True, name)
        self.message.set_text(tr('vault.install_copy_ok'))

    def stage_copy(self, _):
        try:
            data = self.vault.read_small(self.selected())
            describe(data)
        except ERRORS:
            self.message.set_text(tr('vault.analyze_err'))
            return
        self.window.switch(True)
        self.window.select_input(None, data)

    def export_dialog(self, _):
        epoch, name = self.epoch, self.selected()
        def write(path):
            if epoch == self.epoch:
                self.attempt(lambda:self.vault.export(name,path), tr('vault.export_ok'))
        choose(self.window, tr('vault.export_title'), write, name)

    def delete(self, _):
        epoch, name = self.epoch, self.selected()
        dialog = Gtk.MessageDialog(transient_for=self.window,modal=True,text=tr('vault.del_title'),
                                   secondary_text=tr('vault.del_sub'))
        dialog.add_button(tr('dlg.cancel'), Gtk.ResponseType.CANCEL)
        dialog.add_button(tr('dlg.delete'), Gtk.ResponseType.OK)
        def respond(obj, result):
            obj.destroy()
            if epoch == self.epoch and result==Gtk.ResponseType.OK:
                if self.attempt(lambda:self.vault.remove(name), tr('vault.del_ok')) and self.editing==name:
                    self.clear_note()
        dialog.connect('response',respond)
        dialog.present()

    def edit(self, name=None):
        try:
            body = self.vault.read_small(name).decode() if name else ''
            if '\0' in body:
                raise ValueError('binary')
        except ERRORS:
            self.message.set_text(tr('vault.note_err_utf8'))
            return
        self.editing = name
        self.note_name.set_text(name or '')
        self.note_name.set_editable(not name)
        self.note.get_buffer().set_text(body)
        self.editor.set_visible(True)
        (self.note if name else self.note_name).grab_focus()

    def save_note(self, _):
        name = self.note_name.get_text().strip() if not self.editing else self.editing
        if not name:
            self.message.set_text(tr('vault.note_err_name'))
            return
        if not name.endswith('.txt'):
            name += '.txt'
        buf = self.note.get_buffer()
        body = buf.get_text(*buf.get_bounds(),False)
        if self.attempt(lambda:self.vault.save_note(name,body,bool(self.editing)), tr('vault.note_saved')):
            self.clear_note()
