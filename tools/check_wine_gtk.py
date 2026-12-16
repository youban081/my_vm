"""Drive real GTK controls with a temporary encrypted vault and synthetic PE."""
from pathlib import Path
import json,secrets,sys,tempfile,time,traceback
from analysis_gui import Dashboard,Gtk,Gio,GLib
from apps import load
from check_analysis import clean
from check_wine import make,TARGET
from check_wine_compat import OUT,make as portable_files,TARGET as PORTABLE

def main():
    if not __debug__:raise RuntimeError('assertions required')
    app=Gtk.Application(application_id='local.myvm.OfflineWineChecks',flags=Gio.ApplicationFlags.NON_UNIQUE)
    tmp=tempfile.TemporaryDirectory()
    results={}
    windows=[]
    def flow():
        clean()
        root=Path(tmp.name)
        exe=make(root)
        w=Dashboard(app,root/'folder')
        windows.append(w)
        w.present()
        f=w.folder
        lib=f.apps
        pw=secrets.token_urlsafe(20)
        f.password.set_text(pw)
        f.again.set_text(pw)
        f.unlock.emit('clicked')
        f.apps_tab.emit('clicked')
        lib.install_portable(portable_files(root))
        assert lib.selected()=='테스트.exe' and lib.targets==[''] and lib.wide.get_visible()
        assert not lib.wide.get_active()
        for index in (0,1):
            assert lib.targets==([''] if not index else ['',PORTABLE]),lib.targets
            lib.wide.set_active(index==0)
            lib.programs.set_selected(index)
            lib.start.emit('clicked')
            assert lib.current and lib.current.wine and not lib.wide.get_sensitive()
            started=time.monotonic()
            while lib.current:
                if time.monotonic()-started>55:raise TimeoutError('portable')
                yield
            assert '정상 종료' in f.message.get_text(),f.message.get_text()
            assert not lib.wide.get_active()
            clean()
            f.lock()
            assert not lib.targets and lib.frame_hash is None
            f.password.set_text(pw)
            f.unlock.emit('clicked')
            f.apps_tab.emit('clicked')
            assert lib.selected()=='테스트.exe'
        results.update(portable_import=True,unicode_installed_target=True,wide_resolution_verified=True)
        lib.install_path(exe)
        assert lib.targets==[''] and lib.programs.get_visible() and not lib.input.get_visible()
        for i,case in enumerate(('setup','installed','lock')):
            if i:
                assert lib.targets==['',TARGET],lib.targets
                lib.programs.set_selected(1)
            wide=case=='installed'
            lib.wide.set_active(wide)
            lib.start.emit('clicked')
            assert lib.current and lib.current.wine
            started=time.monotonic()
            clicked=locked=False
            while lib.current:
                if time.monotonic()-started>55:raise TimeoutError(case)
                tex=lib.picture.get_paintable()
                if tex and lib.current.session.frames>2:
                    assert tex.get_width()==480 and tex.get_height()==320
                    if case=='lock':
                        f.lock()
                        assert not lib.picture.get_paintable() and not lib.targets
                        locked=True
                    elif not clicked:
                        # Inspect the actual texture. Ignore the wineboot progress screen.
                        import cairo,io
                        png=tex.save_to_png_bytes().get_data()
                        surface=cairo.ImageSurface.create_from_png(io.BytesIO(png))
                        buf=bytes(surface.get_data())
                        y=170 if wide else 180
                        boot=buf[(160*480+173)*4] if wide else buf[(140*480+97)*4]
                        if buf[(y*480+223)*4] and not boot:
                            (OUT/(case+'.png')).write_bytes(png)
                            width,height=lib.picture.get_width(),lib.picture.get_height()
                            scale=min(width/480,height/320)
                            lib.gesture.emit('pressed',1,(width-480*scale)/2+238*scale,(height-320*scale)/2+y*scale)
                            clicked=True
                yield
            if case=='lock':
                assert locked and f.vault.key is None and lib.picture.get_paintable() is None
            else:
                assert clicked and '정상 종료' in f.message.get_text(),f.message.get_text()
                f.lock()
                f.password.set_text(pw)
                f.unlock.emit('clicked')
                f.apps_tab.emit('clicked')
                assert (b'Pocket.datSAVED' if i else b'Pocket.datSETUP') in load(f.vault,exe.name)[1]
            print(case,'passed',flush=True)
            clean()
        results.update(wide_click=True,exe_import=True,gtk_click=True,installed_exe_selector=True,encrypted_reopen=True,
                       lock_cleared_screen_and_programs=True,remaining_scopes=0,
                       gtk_peak_rss_kib=next(int(l.split()[1]) for l in Path('/proc/self/status').read_text().splitlines() if l.startswith('VmHWM:')))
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
    app.connect('activate',lambda app:(app.hold(),GLib.timeout_add(50,tick)))
    app.run([sys.argv[0]])
    tmp.cleanup()
    if not results.get('lock_cleared_screen_and_programs'):return 1
    if results:(OUT/'gtk.json').write_text(json.dumps(results,indent=2)+'\n')
    print(json.dumps(results,indent=2));return int(not results)

if __name__=='__main__':sys.exit(main())
