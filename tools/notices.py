"""Local, read-only license reader. No guest, package cache or vault access."""
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import zipfile

from i18n import tr
from notice_hash import NOTICE_SHA256

ARCHIVE = Path(__file__).resolve().parents[1] / 'licenses/THIRD_PARTY.zip'
MAX_ARCHIVE = 4 * 1024**2
MAX_DOCUMENT = 2 * 1024**2


class Notices:
    def __init__(self, path=ARCHIVE):
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_ARCHIVE:
                raise ValueError('notice archive mismatch')
            stream = os.fdopen(fd, 'rb')
            fd = -1
            with stream:
                data = stream.read(MAX_ARCHIVE + 1)
        finally:
            if fd >= 0:
                os.close(fd)
        if len(data) > MAX_ARCHIVE or hashlib.sha256(data).hexdigest() != NOTICE_SHA256:
            raise ValueError('notice archive mismatch')
        self.archive = zipfile.ZipFile(io.BytesIO(data))
        self.groups = json.loads(self.read('index.json'))
        self.labels = [f"{p['name']}   ·   {p['version']}   ·   {p['origin']}" for p in self.groups]

    def read(self, name):
        entry = self.archive.getinfo(name)
        if not 0 < entry.file_size <= MAX_DOCUMENT:
            raise ValueError('notice size')
        with self.archive.open(entry) as stream:
            data = stream.read(MAX_DOCUMENT + 1)
        if len(data) != entry.file_size or len(data) > MAX_DOCUMENT:
            raise ValueError('notice size')
        return data

    def document(self, group, index):
        ref = self.groups[group]['documents'][index]
        h = ref['sha256']
        data = self.read('texts/'+h+'.txt')
        if len(data) != ref['bytes'] or hashlib.sha256(data).hexdigest() != h:
            raise ValueError('notice text mismatch')
        return data.decode('utf-8')


def show(parent):
    from gi.repository import Gtk
    try:
        notices = Notices()
    except (OSError, ValueError, zipfile.BadZipFile, KeyError):
        dlg = Gtk.MessageDialog(transient_for=parent, modal=True, buttons=Gtk.ButtonsType.CLOSE,
                                text=tr('notices.err_title'),
                                secondary_text=tr('notices.err_sub'))
        dlg.connect('response', lambda window, _: window.destroy())
        dlg.present()
        return dlg

    window = Gtk.Window(title=tr('notices.win_title'), transient_for=parent, destroy_with_parent=True,
                        modal=True, default_width=780, default_height=610)
    body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12,
                   margin_start=22, margin_end=22, margin_top=18, margin_bottom=18)
    window.set_child(body)
    heading = Gtk.Label(label=tr('notices.heading'), xalign=0)
    heading.add_css_class('section')
    body.append(heading)
    sub = Gtk.Label(label=tr('notices.sub'), wrap=True, xalign=0)
    sub.add_css_class('sub')
    body.append(sub)
    line = Gtk.Box(spacing=10)
    body.append(line)
    packages = Gtk.DropDown.new_from_strings(notices.labels)
    packages.set_enable_search(True)
    packages.set_hexpand(True)
    packages.set_tooltip_text(tr('notices.pkg_tip'))
    line.append(packages)
    titles = Gtk.DropDown()
    titles.set_tooltip_text(tr('notices.doc_tip'))
    line.append(titles)
    view = Gtk.TextView(editable=False, cursor_visible=False, wrap_mode=Gtk.WrapMode.WORD_CHAR,
                        left_margin=14, right_margin=14, top_margin=12, bottom_margin=12)
    scroll = Gtk.ScrolledWindow(vexpand=True, has_frame=True)
    scroll.set_child(view)
    body.append(scroll)
    footer = Gtk.Box(spacing=10)
    count = Gtk.Label(xalign=0, hexpand=True)
    count.add_css_class('sub')
    footer.append(count)
    close = Gtk.Button(label=tr('dlg.close'))
    close.connect('clicked', lambda _: window.close())
    footer.append(close)
    body.append(footer)

    def display(*_):
        i, j = packages.get_selected(), titles.get_selected()
        if i >= len(notices.groups) or j >= len(notices.groups[i]['documents']):
            return
        view.get_buffer().set_text(notices.document(i, j))
        scroll.get_vadjustment().set_value(0)
        count.set_text(tr('notices.count', i=i+1, n=len(notices.groups), j=j+1, m=len(notices.groups[i]['documents'])))

    def select(*_):
        i = packages.get_selected()
        if i >= len(notices.groups):
            return
        group = notices.groups[i]
        names = [doc['title'] for doc in group['documents']]
        titles.set_model(Gtk.StringList.new(names))
        titles.set_selected(names.index('LICENSE') if group['name']=='Wine' else 0)
        titles.set_sensitive(len(names)>1)
        display()

    packages.connect('notify::selected', select)
    titles.connect('notify::selected', display)
    select()
    window.present()
    return window
