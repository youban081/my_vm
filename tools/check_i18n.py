"""Offline i18n catalog parity, placeholder safety, and locale detection tests."""
import os
from pathlib import Path
import re
import string
import tempfile
import unittest
from unittest.mock import patch

import analysis
import i18n

ROOT = Path(__file__).resolve().parents[1]


def placeholders(template):
    return {
        field.split('!')[0].split(':')[0]
        for _, field, _, _ in string.Formatter().parse(template)
        if field is not None
    }


class I18nTests(unittest.TestCase):
    def setUp(self):
        self.prev_lang = i18n.get_lang()

    def tearDown(self):
        i18n.set_lang(self.prev_lang, persist=False)

    def test_key_and_placeholder_parity_across_ko_en_ja(self):
        self.assertEqual(set(i18n.STRINGS.keys()), {'ko', 'en', 'ja'})
        ko_keys = set(i18n.STRINGS['ko'].keys())
        self.assertGreater(len(ko_keys), 150)
        for lang in ('en', 'ja'):
            lang_keys = set(i18n.STRINGS[lang].keys())
            self.assertEqual(ko_keys - lang_keys, set(), f'missing in {lang}')
            self.assertEqual(lang_keys - ko_keys, set(), f'extra in {lang}')
        for key in ko_keys:
            base_ph = placeholders(i18n.STRINGS['ko'][key])
            for lang in ('ko', 'en', 'ja'):
                val = i18n.STRINGS[lang][key]
                self.assertIsInstance(val, str)
                self.assertTrue(val.strip(), f'empty value for {lang}:{key}')
                self.assertEqual(
                    placeholders(val), base_ph, f'placeholder mismatch for {lang}:{key}'
                )

    def test_all_ui_tr_keys_exist_in_catalog(self):
        pattern = re.compile(r"\btr\(\s*['\"]([a-z0-9_.]+)['\"]")
        files = [
            ROOT / 'tools/analysis_gui.py',
            ROOT / 'tools/folder_gui.py',
            ROOT / 'tools/app_gui.py',
            ROOT / 'tools/notices.py',
            ROOT / 'tools/analysis.py',
        ]
        found = set()
        for path in files:
            for m in pattern.finditer(path.read_text(encoding='utf-8')):
                key = m.group(1)
                found.add(key)
                self.assertIn(key, i18n.STRINGS['ko'], f'missing key {key} in {path.name}')
        self.assertGreater(len(found), 100)

    def test_locale_detection_priority_and_symlink_safety(self):
        with tempfile.TemporaryDirectory() as tmp:
            pref = Path(tmp) / 'ui-lang'
            with patch.object(i18n, 'PREF_PATH', pref):
                with patch.dict(os.environ, {'MY_VM_LANG': 'ja', 'LANG': 'en_US.UTF-8'}, clear=False):
                    self.assertEqual(i18n.detect_lang(), 'ja')
                with patch.dict(os.environ, {'MY_VM_LANG': '', 'LC_ALL': '', 'LC_MESSAGES': '', 'LANG': 'en_US.UTF-8'}, clear=False):
                    self.assertEqual(i18n.detect_lang(), 'en')
                with patch.dict(os.environ, {'MY_VM_LANG': '', 'LC_ALL': '', 'LC_MESSAGES': '', 'LANG': 'ja_JP.UTF-8'}, clear=False):
                    self.assertEqual(i18n.detect_lang(), 'ja')
                with patch.dict(os.environ, {'MY_VM_LANG': '', 'LC_ALL': '', 'LC_MESSAGES': '', 'LANG': 'C.UTF-8'}, clear=False):
                    self.assertEqual(i18n.detect_lang(), 'ko')
                # Saved preference overrides system LANG.
                i18n.set_lang('en', persist=True)
                self.assertEqual(pref.read_text().strip(), 'en')
                with patch.dict(os.environ, {'MY_VM_LANG': '', 'LC_ALL': '', 'LC_MESSAGES': '', 'LANG': 'ko_KR.UTF-8'}, clear=False):
                    self.assertEqual(i18n.detect_lang(), 'en')
                # Symlinked preference file is ignored safely.
                target = Path(tmp) / 'evil'
                target.write_text('ja\n')
                pref.unlink()
                pref.symlink_to(target)
                self.assertIsNone(i18n._load_saved_lang())

    def test_timeline_and_detail_localize_in_all_languages(self):
        for lang, expected_decoy in (('ko', '변동 없음'), ('en', 'Unchanged'), ('ja', '変更なし')):
            i18n.set_lang(lang, persist=False)
            self.assertEqual(len(i18n.timeline_labels(False)), 10)
            self.assertEqual(len(i18n.timeline_labels(True)), 18)
            self.assertEqual(analysis.detail({'kind': 'decoy_flag', 'value': 0}), expected_decoy)
            self.assertTrue(analysis.exit_text(0))
            self.assertTrue(analysis.exit_text(256 + 9))


if __name__ == '__main__':
    unittest.main(verbosity=2)
