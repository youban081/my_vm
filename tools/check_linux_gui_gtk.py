"""GTK input/rendering tests with real X11 programs in a temporary KVM app vault."""
from pathlib import Path
import json,secrets,sys,tempfile,time,traceback
from analysis_gui import Dashboard,Gtk,Gdk,Gio,GLib
from apps import install,load
from check_analysis import clean
from analysis import ROOT

def main():
    app=Gtk.Application(application_id='local.myvm.LinuxGuiChecks',flags=Gio.ApplicationFlags.NON_UNIQUE)
    tmp=tempfile.TemporaryDirectory();results={};windows=[]
    def flow():
        clean()
        w=Dashboard(app,Path(tmp.name)/'folder');windows.append(w);w.present()
        f=w.folder;lib=f.apps;pw=secrets.token_urlsafe(20)
        f.password.set_text(pw);f.again.set_text(pw);f.unlock.emit('clicked');f.apps_tab.emit('clicked')
        code=b'#!/bin/sh\nmkdir .config\nprintf private > .config/value\n/usr/bin/xmessage -geometry 300x160+0+0 -buttons OK:0 "Offline VM"\n'
        install(f.vault,'gui',code,gui=True);lib.refresh('gui');lib.start.emit('clicked')
        assert lib.current and lib.current.gui
        clicked=False
        while lib.current:
            if lib.current.session.frames>=4 and not clicked:
                tex=lib.picture.get_paintable();assert tex and tex.get_width()==480 and tex.get_height()==320
                (ROOT/'docs/evidence/gui/guest-window.png').write_bytes(tex.save_to_png_bytes().get_data())
                width,height=lib.picture.get_width(),lib.picture.get_height();scale=min(width/480,height/320)
                lib.gesture.emit('pressed',1,(width-480*scale)/2+15*scale,(height-320*scale)/2+148*scale)
                clicked=True
            yield
        assert clicked and '정상 종료' in f.message.get_text(),(f.message.get_text(),lib.output.get_buffer().get_text(*lib.output.get_buffer().get_bounds(),False))
        assert b'private' in load(f.vault,'gui')[1]
        f.lock();assert lib.picture.get_paintable() is None
        f.password.set_text(pw);f.unlock.emit('clicked');f.apps_tab.emit('clicked')
        assert b'private' in load(f.vault,'gui')[1]
        lib.gui_example('editor','xedit');lib.start.emit('clicked')
        def click_at(x,y):
            width,height=lib.picture.get_width(),lib.picture.get_height();scale=min(width/480,height/320)
            lib.gesture.emit('pressed',1,(width-480*scale)/2+x*scale,(height-320*scale)/2+y*scale)
        while lib.current and lib.current.session.frames<4:yield
        assert lib.current
        click_at(120,10)
        for c in 'note.txt':assert lib.keys.emit('key-pressed',ord(c),0,Gdk.ModifierType(0))
        assert lib.keys.emit('key-pressed',0xff0d,0,Gdk.ModifierType(0))
        start_frames=lib.current.session.frames
        while lib.current and (lib.input_queue or lib.current.session.frames<start_frames+12):yield
        assert lib.current
        click_at(30,140)
        for c in 'Hello':assert lib.keys.emit('key-pressed',ord(c),0,Gdk.ModifierType(0))
        click_at(48,10)
        start_frames=lib.current.session.frames
        while lib.current and (lib.input_queue or lib.current.session.frames<start_frames+10):yield
        assert lib.current
        tex=lib.picture.get_paintable()
        (ROOT/'docs/evidence/gui/editor-window.png').write_bytes(tex.save_to_png_bytes().get_data())
        click_at(15,10)
        while lib.current:yield
        assert '정상 종료' in f.message.get_text(),(f.message.get_text(),lib.output.get_buffer().get_text(*lib.output.get_buffer().get_bounds(),False))
        assert b'Hello' in load(f.vault,'editor')[1],load(f.vault,'editor')[1]
        f.lock();f.password.set_text(pw);f.unlock.emit('clicked');f.apps_tab.emit('clicked')
        assert b'Hello' in load(f.vault,'editor')[1]
        lib.gui_example('calculator','xcalc');lib.start.emit('clicked')
        while lib.current and lib.current.session.frames<4:yield
        assert lib.current
        tex=lib.picture.get_paintable();assert tex
        (ROOT/'docs/evidence/gui/calculator-window.png').write_bytes(tex.save_to_png_bytes().get_data())
        assert not lib.keys.emit('key-pressed',Gdk.KEY_a,0,Gdk.ModifierType.CONTROL_MASK)
        assert lib.keys.emit('key-pressed',Gdk.KEY_A,0,Gdk.ModifierType(0))
        f.lock();assert lib.picture.get_paintable() is None
        while lib.current:yield
        assert f.vault.key is None and lib.picture.get_paintable() is None
        clean();results.update(x11_pixels=True,gtk_click_exit=True,nested_restore=True,editor_saved_and_reopened=True,xedit=True,xcalc=True,focused_input=True,lock_clears_screen=True,remaining_scopes=0,gtk_peak_rss_kib=next(int(l.split()[1]) for l in Path('/proc/self/status').read_text().splitlines() if l.startswith('VmHWM:')))
        w.close()
    steps=flow()
    def tick():
        try:next(steps);return True
        except StopIteration:pass
        except Exception:
            traceback.print_exc()
            for w in windows:
                if w.folder.apps.current:
                    s=w.folder.apps.current.session;s.stop();s.finish()
                w.folder.lock()
        app.quit();return False
    app.connect('activate',lambda app:(app.hold(),GLib.timeout_add(40,tick),GLib.timeout_add_seconds(85,app.quit)))
    app.run([sys.argv[0]])
    tmp.cleanup()
    if results:(ROOT/'docs/evidence/gui/gtk.json').write_text(json.dumps(results,indent=2)+'\n')
    print(json.dumps(results,indent=2));return int(not results)

if __name__=='__main__':sys.exit(main())
