"""Live GTK4 verification of Korean / English / Japanese runtime language switching."""
import json
from pathlib import Path
import secrets
import sys
import tempfile
import traceback
from unittest.mock import patch

import i18n
from analysis_gui import Dashboard, Gio, GLib, Gtk
from notices import show as show_notices

OUT = Path(__file__).resolve().parents[1] / 'docs/evidence/hardening'


def main():
    if not __debug__:
        raise RuntimeError('assertions required')
    OUT.mkdir(parents=True, exist_ok=True)
    app = Gtk.Application(
        application_id='local.myvm.I18nGtkChecks',
        flags=Gio.ApplicationFlags.NON_UNIQUE,
    )
    tmp = tempfile.TemporaryDirectory()
    results = {}
    windows = []

    def flow():
        root = Path(tmp.name)
        i18n.set_lang('ko', persist=False)
        w = Dashboard(app, root / 'vault')
        windows.append(w)
        w.present()
        f = w.folder
        lib = f.apps

        # 1. Verify initial Korean UI.
        assert w.personal.get_label() == '보안폴더'
        assert w.temporary.get_label() == '일회성 분석'
        assert f.heading.get_text() == '보안폴더 만들기'

        # 2. Switch to English via the live top-bar dropdown while locked.
        w.lang_select.set_selected(i18n.LANGUAGES.index('en'))
        yield
        assert i18n.get_lang() == 'en'
        assert w.personal.get_label() == 'Secure Vault'
        assert w.temporary.get_label() == 'Disposable Analysis'
        assert w.licenses.get_label() == 'Open Source'
        assert w.offline_pill.get_text() == 'Internet Blocked'
        assert f.heading.get_text() == 'Create Secure Vault'
        assert f.unlock.get_label() == 'Create Vault'
        # Check English password strength hint.
        f.password.set_text('short')
        assert 'at least 12 characters' in f.strength.get_text()

        # 3. Create & unlock vault in English, then switch to Japanese while unlocked!
        pw = secrets.token_urlsafe(18) + '!9A'
        f.password.set_text(pw)
        assert 'Strong' in f.strength.get_text()
        f.again.set_text(pw)
        f.unlock.emit('clicked')
        assert 'Seccomp=2' in w.custody_pill.get_text()
        assert f.files_tab.get_label() == 'Files & Notes'
        assert f.security_btn.get_label() == 'Security'

        w.lang_select.set_selected(i18n.LANGUAGES.index('ja'))
        yield
        assert i18n.get_lang() == 'ja'
        assert w.personal.get_label() == 'セキュリティフォルダ'
        assert w.temporary.get_label() == '使い捨て解析'
        assert w.licenses.get_label() == 'オープンソース'
        assert w.offline_pill.get_text() == 'インターネット遮断'
        assert 'Rust 鍵金庫' in w.custody_pill.get_text()
        assert f.files_tab.get_label() == 'ファイルとメモ'
        assert f.apps_tab.get_label() == 'アプリ'
        assert f.security_btn.get_label() == 'セキュリティ設定'

        # Verify Apps tab in Japanese.
        f.apps_tab.emit('clicked')
        assert lib.install.get_label() == 'アプリ導入'
        assert lib.folder_import.get_label() == 'フォルダ取り込み'
        assert lib.start.get_label() == '実行'

        # Verify Security Settings dialog opens in Japanese.
        sec_dlg = f.open_security_dialog()
        assert sec_dlg.get_title() == 'セキュリティフォルダ設定'
        sec_dlg.destroy()

        # Verify Open Source Notices window opens in Japanese.
        notice_win = show_notices(w)
        assert notice_win.get_title() == 'オープンソースライセンス'
        notice_win.close()

        # Verify Disposable Analysis tab switches cleanly to English & Japanese.
        w.switch(True)
        assert w.ana_heading.get_text() == '使い捨て解析'
        assert w.select.get_label() == 'ファイル選択'
        assert w.start.get_label() == 'セルフテスト'

        w.lang_select.set_selected(i18n.LANGUAGES.index('en'))
        yield
        assert w.ana_heading.get_text() == 'Disposable Analysis'
        assert w.select.get_label() == 'Select File'
        assert w.start.get_label() == 'Self-Test'

        # Restore Korean cleanly.
        w.lang_select.set_selected(i18n.LANGUAGES.index('ko'))
        yield
        assert i18n.get_lang() == 'ko'
        assert w.personal.get_label() == '보안폴더'
        assert w.ana_heading.get_text() == '일회성 분석'

        f.lock()
        results.update(
            languages=['ko', 'en', 'ja'],
            locked_live_switch=True,
            unlocked_vault_and_apps_switch=True,
            security_dialog_localized=True,
            notices_window_localized=True,
            analysis_tab_localized=True,
            restored_ko=True,
        )
        w.close()

    steps = flow()

    def tick():
        try:
            next(steps)
            return True
        except StopIteration:
            pass
        except Exception:
            traceback.print_exc()
            for w in windows:
                w.folder.lock()
        app.quit()
        return False

    app.connect('activate', lambda a: (a.hold(), GLib.timeout_add(30, tick)))
    with tmp, patch.object(i18n, 'PREF_PATH', Path(tmp.name) / 'ui-lang'):
        app.run([sys.argv[0]])
        assert i18n._load_saved_lang() == 'ko'
    if not results.get('restored_ko'):
        return 1
    (OUT / 'i18n-gtk.json').write_text(json.dumps(results, indent=2) + '\n')
    print(json.dumps(results, indent=2))
    return 0


if __name__ == '__main__':
    sys.exit(main())
