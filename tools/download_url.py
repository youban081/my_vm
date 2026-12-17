"""Strict HTTPS URL validation and bounded streaming HTTP reader.

Never echoes or logs user URLs, hostnames, query strings, or response bodies.
"""
import ipaddress
import re
from urllib.parse import urlsplit

MAX_DOWNLOAD_BYTES = 1024 * 1024
MAX_URL_LENGTH = 2048
STREAM_CHUNK_BYTES = 4096

_LABEL_RE = re.compile(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$')
_FORBIDDEN_TLDS = frozenset((
    'local',
    'localhost',
    'lan',
    'internal',
    'home',
    'arpa',
    'invalid',
    'example',
    'test',
    'onion',
))


def is_public_ipv4(addr: str) -> bool:
    """Return True only for globally routable unicast IPv4 addresses."""
    try:
        ip = ipaddress.IPv4Address(addr)
    except ValueError:
        return False
    return ip.is_global and not ip.is_multicast and not ip.is_reserved


def validate_https_url(raw_url: str) -> tuple[str, str]:
    """Validate an untrusted HTTPS URL and return (ascii_hostname, request_target).

    Enforces:
    - https:// scheme only
    - TCP port 443 only (implicit or explicit :443)
    - No userinfo, no fragment, no control characters or whitespace
    - Public FQDN only (no IPv4/IPv6 literals, no localhost/internal/special TLDs)
    - Printable ASCII request-target to prevent HTTP/1.1 header smuggling
    """
    if not isinstance(raw_url, str) or not (1 <= len(raw_url) <= MAX_URL_LENGTH):
        raise ValueError('invalid_url_length')
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in raw_url):
        raise ValueError('invalid_url_chars')
    if '\\' in raw_url:
        raise ValueError('invalid_url_backslash')

    parsed = urlsplit(raw_url)
    if parsed.scheme.lower() != 'https':
        raise ValueError('https_required')
    if parsed.username is not None or parsed.password is not None:
        raise ValueError('userinfo_forbidden')
    if parsed.fragment:
        raise ValueError('fragment_forbidden')
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError('invalid_port') from exc
    if port is not None and port != 443:
        raise ValueError('port_443_only')

    raw_host = parsed.hostname
    if not raw_host or ':' in raw_host or raw_host.endswith('.'):
        raise ValueError('invalid_hostname')

    try:
        host = raw_host.encode('idna').decode('ascii').lower()
    except UnicodeError as exc:
        raise ValueError('invalid_hostname') from exc

    if len(host) > 253 or '.' not in host:
        raise ValueError('invalid_hostname')

    # Reject any IP literal (decimal, dotted, etc.).
    try:
        ipaddress.ip_address(host)
        raise ValueError('ip_literal_forbidden')
    except ValueError as exc:
        if str(exc) == 'ip_literal_forbidden':
            raise

    labels = host.split('.')
    if len(labels) < 2:
        raise ValueError('invalid_hostname')
    if any(not _LABEL_RE.match(label) for label in labels):
        raise ValueError('invalid_hostname')
    # Reject numeric-only TLDs (blocks decimal/octal/hex IPv4 obfuscation).
    if labels[-1].isdigit() or labels[-1] in _FORBIDDEN_TLDS:
        raise ValueError('forbidden_domain')

    path = parsed.path or '/'
    if not path.startswith('/'):
        raise ValueError('invalid_path')
    target = f'{path}?{parsed.query}' if parsed.query else path
    if any(not (0x21 <= ord(ch) <= 0x7E) for ch in target):
        raise ValueError('invalid_path_chars')

    return host, target


def read_bounded_http_body(resp, limit: int = MAX_DOWNLOAD_BYTES,
                           chunk_size: int = STREAM_CHUNK_BYTES,
                           on_chunk=None) -> bytearray:
    """Read an HTTP/1.1 response body strictly within limit, rejecting redirects and compression.

    Returns a mutable bytearray so callers can explicitly zeroize it when done.
    """
    if resp.status != 200:
        raise ValueError(f'http_status_{resp.status}')
    if resp.getheader('Content-Encoding'):
        raise ValueError('content_encoding_forbidden')
    if resp.getheader('Location'):
        raise ValueError('redirect_forbidden')

    content_length = resp.getheader('Content-Length')
    if content_length is not None:
        try:
            declared = int(content_length.strip())
        except ValueError as exc:
            raise ValueError('invalid_content_length') from exc
        if declared < 0 or declared > limit:
            raise ValueError('body_too_large')

    buf = bytearray()
    try:
        while True:
            remaining = (limit + 1) - len(buf)
            want = min(chunk_size, remaining)
            chunk = resp.read(want)
            if not chunk:
                break
            buf.extend(chunk)
            if len(buf) > limit:
                raise ValueError('body_too_large')
            if on_chunk is not None:
                on_chunk(len(buf))
    except BaseException:
        for i in range(len(buf)):
            buf[i] = 0
        buf.clear()
        raise

    if not buf:
        raise ValueError('empty_body')
    if content_length is not None and len(buf) != declared:
        for i in range(len(buf)):
            buf[i] = 0
        buf.clear()
        raise ValueError('truncated_body')
    return buf


def wipe_bytearray(buf: bytearray | None) -> None:
    """Overwrite a mutable bytearray in place with zeros and clear it."""
    if buf is None:
        return
    for i in range(len(buf)):
        buf[i] = 0
    buf.clear()
