"""Automatic capture-time context for PKT metadata."""
from datetime import datetime
import os
from pathlib import Path
import re
import tempfile
import time

LOCALES = frozenset(('enUS', 'enGB', 'deDE', 'esES', 'esMX', 'frFR', 'itIT',
                     'koKR', 'ptBR', 'ruRU', 'zhCN', 'zhTW'))


def validate_metadata(value):
    if type(value) is not dict or type(value.get('schema')) is not int or value['schema'] != 1:
        raise ValueError('invalid_capture_metadata')
    offset = value.get('utc_offset_seconds')
    if type(offset) is not int or not -14*3600 <= offset <= 14*3600 or offset % 60:
        raise ValueError('invalid_utc_offset')
    if type(value.get('locale')) is not str or value['locale'] not in LOCALES:
        raise ValueError('invalid_locale')
    return {'schema': 1, 'utc_offset_seconds': offset, 'locale': value['locale']}


def _setting(wow, pattern):
    """Read one Config.wtf setting; never retain the rest of the file.

    Returns None when the file is unavailable and b'' when the setting is absent.
    """
    try:
        with (Path(wow).parent/'WTF'/'Config.wtf').open('rb') as stream:
            raw = stream.read(1024*1024+1)
    except OSError:
        return None
    if len(raw) > 1024*1024:
        return None
    matches = re.findall(rb'^\s*SET\s+'+pattern+rb'\s*$', raw.removeprefix(b'\xef\xbb\xbf'), re.MULTILINE)
    return matches[-1] if matches else b''


def game_locale(wow):
    value = _setting(wow, rb'textLocale\s+"([a-z]{2}[A-Z]{2})"')
    if value and value.decode('ascii') in LOCALES:
        return value.decode('ascii'), 'game_config'
    return 'enUS', 'fallback'


def prefers_tcp(wow):
    """Whether WoW is set to use TCP for the world; None when it cannot be read."""
    value = _setting(wow, rb'(?i:userTCPSelection)\s+"([^"\r\n]{0,16})"')
    return None if value is None else value == b'1'


def forever_without_tcp(clients):
    """Return the Forever client whose settings are known to lack the TCP option."""
    return next((Path(wow) for wow in clients
                 if Path(wow).parent.name.lower() == '_forever_' and prefers_tcp(wow) is False), None)


def _write_new(target, data):
    """Replace a file in one step so that a failure leaves the previous one."""
    fd, name = tempfile.mkstemp(prefix='Config-', suffix='.tmp', dir=target.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, target)
    finally:
        Path(name).unlink(missing_ok=True)


def enable_tcp(wow):
    """Set userTCPSelection to 1 in Config.wtf, only after the user asks for it.

    WoW must be closed because it rewrites this file on exit. Every other byte is
    preserved and the previous file stays beside it as Config.wtf.hxark-backup.
    To undo, change only this setting: the copy would also revert newer settings.
    """
    config = Path(wow).parent/'WTF'/'Config.wtf'
    info = config.lstat()
    if config.is_symlink() or getattr(info, 'st_file_attributes', 0) & 0x400 or not 0 < info.st_size <= 1024*1024:
        raise ValueError('game_config_unavailable')
    raw = config.read_bytes()
    line = b'SET userTCPSelection "1"'
    setting = rb'(?im)^[ \t]*SET[ \t]+userTCPSelection[ \t]+"[^"\r\n]*"[ \t]*(\r?\n|\r?\Z)'
    found = re.search(setting, raw)
    if found:
        # Replace the first line and drop repeated ones.
        changed = raw[:found.start()] + line + found[1] + re.sub(setting, b'', raw[found.end():])
    else:
        newline = b'\r\n' if b'\r\n' in raw or b'\n' not in raw else b'\n'
        changed = raw + (b'' if raw.endswith(b'\n') else newline) + line + newline
    if changed == raw:
        return  # Already set: a second call must not replace the good copy.
    # The copy is complete and checked before the game file changes.
    backup = config.with_name('Config.wtf.hxark-backup')
    _write_new(backup, raw)
    if backup.read_bytes() != raw:
        raise ValueError('game_config_backup_failed')
    if config.read_bytes() != raw:
        raise ValueError('game_config_changed')
    _write_new(config, changed)
    if config.read_bytes() != changed:
        raise ValueError('game_config_not_saved')


def capture_context(wow):
    """Snapshot the client's locale and host's UTC offset when WoW is detected."""
    locale, source = game_locale(wow)
    now = datetime.now().astimezone()
    value = {'schema': 1, 'utc_offset_seconds': int(now.utcoffset().total_seconds()),
             'locale': locale, 'locale_source': source,
             'recorded_at_unix_ns': time.time_ns(), 'offset_source': 'capture_host'}
    validate_metadata(value)
    return value
