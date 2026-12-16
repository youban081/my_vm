"""Unified GTK4 design system, CSS theme, and shared widget builders."""
from gi.repository import Gdk, Gtk

from i18n import tr

H = Gtk.Orientation.HORIZONTAL
V = Gtk.Orientation.VERTICAL

CSS = b"""
window {
    background: #f2f6f4;
    color: #162b25;
    font-family: sans-serif;
}

/* Header & Navigation */
.top {
    background: linear-gradient(180deg, #0d3a2f, #114739);
    color: #ffffff;
    padding: 15px 22px;
    border-bottom: 1px solid #092b22;
}
.top .sub {
    color: #bde6d6;
}
.top button {
    background: rgba(255, 255, 255, 0.11);
    color: #effaf5;
    border: 1px solid rgba(255, 255, 255, 0.18);
}
.top button:hover {
    background: rgba(255, 255, 255, 0.20);
}
.top button.start {
    background: #87eeb9;
    color: #063425;
    border: 1px solid #6fe2a7;
}
.top button.start:hover {
    background: #9df3c6;
}
.top button.stop {
    background: #ffd8cc;
    color: #7c2312;
    border: 1px solid #f4b6a4;
}
.top dropdown > button {
    background: rgba(255, 255, 255, 0.11);
    color: #effaf5;
    border: 1px solid rgba(255, 255, 255, 0.18);
    padding: 6px 10px;
}

/* Security Posture Strip */
.sec-bar {
    background: #08271f;
    color: #d6f2e6;
    padding: 6px 22px;
    border-bottom: 1px solid #134a3b;
}
.sec-pill {
    background: rgba(135, 238, 185, 0.13);
    color: #c2f7dd;
    border: 1px solid rgba(135, 238, 185, 0.25);
    border-radius: 999px;
    padding: 2px 10px;
    font-size: 11px;
    font-weight: 700;
}
.sec-pill-warn {
    background: rgba(240, 152, 62, 0.22);
    color: #ffe2be;
    border: 1px solid rgba(240, 152, 62, 0.45);
    border-radius: 999px;
    padding: 2px 10px;
    font-size: 11px;
    font-weight: 700;
}
.orphan-bar {
    background: #fff1de;
    color: #7a3605;
    padding: 10px 22px;
    border-bottom: 1px solid #ecc490;
}

/* Typography */
.title {
    font-size: 20px;
    font-weight: 800;
    letter-spacing: -0.2px;
}
.section {
    font-size: 15px;
    font-weight: 750;
    color: #103229;
}
.sub {
    font-size: 12.5px;
    color: #546d65;
}
.value {
    font-size: 18px;
    font-weight: 750;
    color: #105e47;
}
.time {
    color: #4c6f63;
    font-family: monospace;
    font-size: 12px;
}

/* Cards & Panels */
.card {
    background: #ffffff;
    border: 1px solid #d7e3dd;
    border-radius: 14px;
    padding: 16px;
    box-shadow: 0 1px 4px rgba(13, 56, 45, 0.05);
}
.gate-card {
    background: #ffffff;
    border: 1px solid #d0dfd7;
    border-radius: 18px;
    padding: 24px 26px;
    box-shadow: 0 8px 24px rgba(13, 56, 45, 0.09);
}
.status-strip {
    background: #e6f2ec;
    color: #124837;
    border: 1px solid #cde2d7;
    border-radius: 10px;
    padding: 8px 13px;
    font-size: 12.5px;
    font-weight: 600;
}

/* Lists & Rows */
listbox {
    background: transparent;
}
listbox row {
    border-radius: 9px;
    margin: 2px 0;
    padding: 2px 6px;
    transition: background 110ms ease;
}
listbox row:hover {
    background: #eef6f2;
}
listbox row:selected {
    background: #daf0e5;
    color: #0b3c2d;
}
.row {
    padding: 6px 4px;
    border-bottom: 1px solid #edf2ef;
}
listbox row .row {
    border-bottom: none;
}

/* Pills & Badges */
.pill {
    background: #dff3e9;
    color: #115740;
    border: 1px solid #c0e6d4;
    border-radius: 999px;
    padding: 3px 11px;
    font-weight: 700;
    font-size: 12px;
}
.warning {
    background: #fff2df;
    color: #843d07;
    border: 1px solid #f0cfa1;
    padding: 9px 13px;
    border-radius: 10px;
}
.badge-cli {
    background: #e3edf3;
    color: #1c4c63;
    border-radius: 7px;
    padding: 2px 7px;
    font-size: 11px;
    font-weight: 700;
}
.badge-gui {
    background: #e4ebf9;
    color: #1b428c;
    border-radius: 7px;
    padding: 2px 7px;
    font-size: 11px;
    font-weight: 700;
}
.badge-wine {
    background: #dff3e8;
    color: #125840;
    border-radius: 7px;
    padding: 2px 7px;
    font-size: 11px;
    font-weight: 700;
}
.badge-wow {
    background: #f1e6fb;
    color: #5d248f;
    border-radius: 7px;
    padding: 2px 7px;
    font-size: 11px;
    font-weight: 700;
}
.strength-weak {
    color: #b43921;
    font-size: 12px;
    font-weight: 700;
}
.strength-fair {
    color: #935909;
    font-size: 12px;
    font-weight: 700;
}
.strength-strong {
    color: #126a4a;
    font-size: 12px;
    font-weight: 700;
}

/* Inputs & Buttons */
entry, passwordentry, searchentry {
    border-radius: 9px;
    border: 1px solid #c9d9d1;
    background: #fbfdfc;
    padding: 5px 9px;
}
entry:focus-within, passwordentry:focus-within, searchentry:focus-within {
    border-color: #148562;
    box-shadow: 0 0 0 2px rgba(20, 133, 98, 0.18);
}
textview {
    background: #fbfdfc;
    color: #162b25;
}
button {
    border-radius: 9px;
    padding: 7px 13px;
    font-weight: 700;
    background: #e9f1ed;
    color: #14362c;
    border: 1px solid #d1e0d8;
    transition: background 110ms ease, border-color 110ms ease;
}
button:hover {
    background: #dceae3;
    border-color: #bdd3c8;
}
button.start {
    background: #147a5b;
    color: #ffffff;
    border: 1px solid #0f684d;
}
button.start:hover {
    background: #178b68;
}
button.stop {
    background: #fde5dd;
    color: #8b2814;
    border: 1px solid #f4c6b8;
}
button.stop:hover {
    background: #fbd5c9;
}
button.tab-active {
    background: #147a5b;
    color: #ffffff;
    border: 1px solid #0f684d;
}
button:disabled {
    opacity: 0.48;
}

/* Guest Viewport & Quota Bar */
.screen {
    background: #07192e;
    border: 2px solid #13314c;
    border-radius: 10px;
}
.screen:focus {
    outline: 2px solid #169870;
    outline-offset: 2px;
}
progressbar trough {
    min-height: 7px;
    border-radius: 999px;
    background: #e3ece8;
}
progressbar progress {
    min-height: 7px;
    border-radius: 999px;
    background: linear-gradient(90deg, #158763, #24a97d);
}
"""


def install_theme():
    """Apply the unified GTK4 CSS theme once to the default display."""
    display = Gdk.Display.get_default()
    if display is None:
        return
    provider = Gtk.CssProvider()
    provider.load_from_data(CSS)
    Gtk.StyleContext.add_provider_for_display(display, provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)


def label(text, style='', expand=False, wrap=False):
    widget = Gtk.Label(label=text, xalign=0, hexpand=expand, wrap=wrap)
    if style:
        widget.add_css_class(style)
    return widget


def box(parent, direction=V, gap=8, style=''):
    child = Gtk.Box(orientation=direction, spacing=gap)
    if style:
        child.add_css_class(style)
    parent.append(child)
    return child


def action(parent, caption, callback, style=''):
    button = Gtk.Button(label=caption)
    if style:
        button.add_css_class(style)
    button.connect('clicked', callback)
    parent.append(button)
    return button


def fmt_size(size_bytes):
    if size_bytes >= 1048576:
        return f'{size_bytes / 1048576:.2f} MiB'
    if size_bytes >= 1024:
        return f'{size_bytes / 1024:.1f} KiB'
    return f'{size_bytes:,} B'


def choose_file(window, title, callback, save_name=None):
    is_save = save_name is not None
    dialog = Gtk.FileChooserNative.new(
        title,
        window,
        Gtk.FileChooserAction.SAVE if is_save else Gtk.FileChooserAction.OPEN,
        tr('dlg.export') if is_save else tr('dlg.select'),
        tr('dlg.cancel'),
    )
    dialog.set_modal(True)
    if is_save:
        dialog.set_current_name(save_name)

    def response(obj, result):
        selected = obj.get_file() if result == Gtk.ResponseType.ACCEPT else None
        obj.destroy()
        if selected:
            callback(selected.get_path())

    dialog.connect('response', response)
    dialog.show()
