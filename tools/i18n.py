"""Offline UI internationalization (Korean, English, Japanese).

Translation catalogs are stored as bounded local JSON files under tools/locales/
and loaded read-only with O_NOFOLLOW; no untrusted paths are ever read.
"""
import json
import os
from pathlib import Path
import secrets
import stat

ROOT = Path(__file__).resolve().parents[1]
LOCALE_DIR = Path(__file__).resolve().parent / 'locales'
PREF_PATH = ROOT / '.state/ui-lang'
LANGUAGES = ('ko', 'en', 'ja')
LANGUAGE_LABELS = ('한국어', 'English', '日本語')
MAX_LOCALE_BYTES = 256 * 1024

_current = None
_listeners = []


def _load_locale(lang):
    path = LOCALE_DIR / f'{lang}.json'
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    stream = None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or not 0 < st.st_size <= MAX_LOCALE_BYTES:
            raise ValueError(f'invalid locale file: {lang}')
        stream = os.fdopen(fd, 'r', encoding='utf-8')
        fd = -1
        with stream:
            data = json.load(stream)
    finally:
        if fd >= 0:
            os.close(fd)
    if not isinstance(data, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in data.items()):
        raise ValueError(f'malformed locale catalog: {lang}')
    return data


STRINGS = {lang: _load_locale(lang) for lang in LANGUAGES}


def _normalize(code):
    if not code:
        return None
    low = str(code).strip().lower()
    for lang in LANGUAGES:
        if low == lang or low.startswith(lang + '_') or low.startswith(lang + '-'):
            return lang
    return None


def _load_saved_lang():
    try:
        fd = os.open(PREF_PATH, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_size > 16:
            return None
        stream = os.fdopen(fd, 'r', encoding='utf-8')
        fd = -1
        with stream:
            return _normalize(stream.read(16))
    except (OSError, UnicodeError):
        return None
    finally:
        if fd >= 0:
            os.close(fd)


def _save_lang(lang):
    state_dir = PREF_PATH.parent
    tmp = None
    try:
        state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        st = state_dir.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
            return
        tmp = state_dir / f'.ui-lang-{secrets.token_hex(8)}.tmp'
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            f.write(lang + '\n')
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, PREF_PATH)
        tmp = None
    except OSError:
        pass
    finally:
        if tmp is not None:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass


def detect_lang():
    env_override = _normalize(os.environ.get('MY_VM_LANG'))
    if env_override:
        return env_override
    saved = _load_saved_lang()
    if saved:
        return saved
    for key in ('LC_ALL', 'LC_MESSAGES', 'LANG'):
        found = _normalize(os.environ.get(key))
        if found:
            return found
    return 'ko'


def get_lang():
    global _current
    if _current is None:
        _current = detect_lang()
    return _current


def set_lang(lang, *, persist=True):
    global _current
    code = _normalize(lang)
    if code not in LANGUAGES:
        raise ValueError(f'unsupported language: {lang}')
    changed = (code != _current)
    _current = code
    if persist:
        _save_lang(code)
    if changed:
        for cb in list(_listeners):
            cb(code)
    return code


def subscribe(callback):
    if callback not in _listeners:
        _listeners.append(callback)


def unsubscribe(callback):
    if callback in _listeners:
        _listeners.remove(callback)


def tr(key, **kwargs):
    """Translate a catalog key in the active language with safe formatting."""
    lang = get_lang()
    template = STRINGS.get(lang, STRINGS['ko'])[key]
    return template.format(**kwargs) if kwargs else template


def timeline_labels(file_mode):
    prefix = 'ev.file.' if file_mode else 'ev.diag.'
    count = 18 if file_mode else 10
    return tuple(tr(f'{prefix}{i}') for i in range(count))
