"""Exercise the real dashboard using only a new temporary, locked folder."""
import json
from pathlib import Path
import sys
import tempfile
import traceback

from analysis_gui import Dashboard, Gtk, Gio, GLib
from notices import Notices


def main():
    if not __debug__:raise RuntimeError('assertions required')
    app=Gtk.Application(application_id='local.myvm.NoticeTest', flags=Gio.ApplicationFlags.NON_UNIQUE)
    done={}
    with tempfile.TemporaryDirectory() as td:
        def activate(_):
            w=Dashboard(app, Path(td)/'unopened')
            w.present()
            def run():
                try:
                    assert w.folder.vault.key is None
                    w.licenses.emit('clicked')
                    dialog=next(x for x in Gtk.Window.list_toplevels() if x.get_transient_for()==w)
                    body=dialog.get_child()
                    line=body.get_first_child().get_next_sibling().get_next_sibling()
                    packages,titles=line.get_first_child(),line.get_last_child()
                    view=line.get_next_sibling().get_child()
                    n=Notices()
                    def check():
                        buf=view.get_buffer()
                        text=buf.get_text(*buf.get_bounds(),False)
                        assert text==n.document(packages.get_selected(),titles.get_selected())
                        return text
                    assert packages.get_enable_search() and 'Lesser General Public License' in check()
                    titles.set_selected(next(i for i,doc in enumerate(n.groups[0]['documents']) if doc['title']=='COPYING.LIB'))
                    assert 'Version 2.1' in check()
                    for name in ('Linux','libz-mingw-w64','libwine','kvm-ioctls','Wine'):
                        packages.set_selected(next(i for i,p in enumerate(n.groups) if p['name']==name))
                        check()
                    body.get_last_child().get_last_child().emit('clicked')
                    assert not dialog.get_visible() and w.folder.vault.key is None
                    assert not w.session and not w.folder.apps.current and not (Path(td)/'unopened').exists()
                    done.update(wine_license=True,lgpl_text=True,selection=True,closed=True,
                                vault_locked=True,no_guest=True,groups=len(n.groups))
                except Exception:
                    traceback.print_exc()
                finally:
                    w.close()
                    app.quit()
                return False
            GLib.timeout_add(150,run)
        app.connect('activate',activate)
        app.run([sys.argv[0]])
    if not done:raise SystemExit(1)
    print(json.dumps(done,indent=2))


if __name__=='__main__':main()
