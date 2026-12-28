"""Check for a newer public release. Only notifies; nothing is downloaded or installed."""
import json
import re
import urllib.request

from .updates import NoRedirect

# The numeric repository id stays valid if the repository is renamed.
LATEST_URL = 'https://api.github.com/repositories/1435201265/releases/latest'
# Fixed address: a link received in the response is never opened.
DOWNLOAD_PAGE = 'https://github.com/HXARK/WOW-Sniffer-Forever-Retail/releases/latest'
MAX_RESPONSE = 256 * 1024


def _version(value):
    match = re.fullmatch(r'v?(\d{1,6})\.(\d{1,6})\.(\d{1,6})', value, re.ASCII) if type(value) is str else None
    if match is None:
        raise ValueError('invalid_release_version')
    return tuple(map(int, match.groups()))


def newer(raw, current):
    """Return the published version when it is newer than current, otherwise None."""
    value = json.loads(raw)
    if type(value) is not dict or value.get('draft') is not False or value.get('prerelease') is not False:
        raise ValueError('invalid_release')
    latest = _version(value.get('tag_name'))
    return '.'.join(map(str, latest)) if latest > _version(current) else None


def check(current):
    from .transport import tls_context
    request = urllib.request.Request(LATEST_URL, headers={
        'User-Agent': 'HXARK-Sniffer', 'Accept': 'application/vnd.github+json'})
    opener = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPSHandler(context=tls_context()))
    with opener.open(request, timeout=5) as response:
        raw = response.read(MAX_RESPONSE + 1)
    if len(raw) > MAX_RESPONSE:
        raise ValueError('release_size_limit')
    return newer(raw, current)
