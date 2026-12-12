"""Conservative, bounded static-HTML accessibility scanner.

URL requests pin each validated DNS result to the TCP connection. This prevents
requests/urllib3 from performing a second, attacker-controlled DNS lookup.
"""
from __future__ import annotations

import ipaddress
import re
import socket
import time
import urllib.parse
import urllib.robotparser
from dataclasses import dataclass
from typing import Iterable

import requests
import urllib3
from bs4 import BeautifulSoup
from requests.adapters import HTTPAdapter
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool


class ScanError(Exception):
    """Expected user-facing scan failure."""


WEIGHTS = {'critical': 10, 'serious': 6, 'moderate': 3, 'minor': 1}
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_REDIRECTS = 5
USER_AGENT = 'Myriad-AccessCheck/1.1 (+https://example.invalid/accesscheck)'


def _resolve_public(host: str, port: int) -> list[str]:
    try:
        answers = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (OSError, socket.gaierror) as exc:
        raise ScanError('Unable to resolve URL safely.') from exc
    addresses = sorted({item[4][0].split('%', 1)[0] for item in answers})
    if not addresses:
        raise ScanError('The hostname did not resolve to a public address.')
    for address in addresses:
        try:
            ip = ipaddress.ip_address(address)
        except ValueError as exc:
            raise ScanError('The hostname resolved to an invalid address.') from exc
        if not ip.is_global:
            raise ScanError('Private, local, reserved, link-local, or otherwise non-public targets are blocked.')
    return addresses


def safe_url(url: str):
    if not isinstance(url, str) or len(url) > 2048:
        raise ScanError('Enter a valid URL no longer than 2048 characters.')
    try:
        parsed = urllib.parse.urlsplit(url.strip())
        # Accessing .port also validates malformed port syntax.
        port = parsed.port or (443 if parsed.scheme.lower() == 'https' else 80)
        host = parsed.hostname
    except ValueError as exc:
        raise ScanError('The URL is malformed.') from exc
    if (parsed.scheme.lower() not in ('http', 'https') or not host
            or parsed.username is not None or parsed.password is not None):
        raise ScanError('Only public HTTP(S) URLs without credentials are allowed.')
    if any(ord(ch) < 32 for ch in url):
        raise ScanError('The URL contains invalid control characters.')
    _resolve_public(host, port)
    return parsed


class _PinnedHTTPConnection(HTTPConnection):
    def __init__(self, *args, pinned_ip: str, **kwargs):
        self._pinned_ip = pinned_ip
        super().__init__(*args, **kwargs)

    def _new_conn(self):
        from urllib3.util import connection
        try:
            sock = connection.create_connection(
                (self._pinned_ip, self.port), self.timeout,
                source_address=self.source_address, socket_options=self.socket_options,
            )
        except OSError as exc:
            from urllib3.exceptions import NewConnectionError
            raise NewConnectionError(self, f'Pinned connection failed: {exc}') from exc
        return sock


class _PinnedHTTPSConnection(HTTPSConnection):
    def __init__(self, *args, pinned_ip: str, **kwargs):
        self._pinned_ip = pinned_ip
        super().__init__(*args, **kwargs)

    def _new_conn(self):
        from urllib3.util import connection
        try:
            sock = connection.create_connection(
                (self._pinned_ip, self.port), self.timeout,
                source_address=self.source_address, socket_options=self.socket_options,
            )
        except OSError as exc:
            from urllib3.exceptions import NewConnectionError
            raise NewConnectionError(self, f'Pinned connection failed: {exc}') from exc
        return sock


class _PinnedHTTPPool(HTTPConnectionPool):
    ConnectionCls = _PinnedHTTPConnection


class _PinnedHTTPSPool(HTTPSConnectionPool):
    ConnectionCls = _PinnedHTTPSConnection


class _PinnedAdapter(HTTPAdapter):
    def __init__(self, pinned_ip: str, **kwargs):
        self.pinned_ip = pinned_ip
        super().__init__(**kwargs)

    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
        pool_kwargs['pinned_ip'] = self.pinned_ip
        self.poolmanager = urllib3.PoolManager(
            num_pools=connections, maxsize=maxsize, block=block,
            **pool_kwargs,
        )
        self.poolmanager.pool_classes_by_scheme = {
            'http': _PinnedHTTPPool, 'https': _PinnedHTTPSPool,
        }


def _session_for(url: str) -> requests.Session:
    parsed = urllib.parse.urlsplit(url)
    port = parsed.port or (443 if parsed.scheme == 'https' else 80)
    addresses = _resolve_public(parsed.hostname, port)
    session = requests.Session()
    session.trust_env = False  # Ignore HTTP(S)_PROXY and netrc from the host.
    adapter = _PinnedAdapter(addresses[0], max_retries=0, pool_connections=1, pool_maxsize=1)
    session.mount('http://', adapter)
    session.mount('https://', adapter)
    return session


def _fetch(url: str, *, timeout: tuple[float, float] = (4, 8)) -> bytes:
    parsed = safe_url(url)
    normalized = urllib.parse.urlunsplit((parsed.scheme.lower(), parsed.netloc, parsed.path or '/', parsed.query, ''))
    current = normalized
    for _ in range(MAX_REDIRECTS + 1):
        p = safe_url(current)
        session = _session_for(current)
        try:
            with session.get(current, timeout=timeout, allow_redirects=False,
                             headers={'User-Agent': USER_AGENT, 'Accept': 'text/html,text/plain;q=0.9,*/*;q=0.1'},
                             stream=True) as response:
                if response.is_redirect or response.is_permanent_redirect:
                    location = response.headers.get('Location')
                    if not location:
                        raise ScanError('The server returned a redirect without a destination.')
                    target = urllib.parse.urljoin(current, location)
                    target_parsed = safe_url(target)
                    if target_parsed.scheme != parsed.scheme or target_parsed.netloc.lower() != parsed.netloc.lower():
                        raise ScanError('Cross-origin redirects are blocked.')
                    current = target
                    continue
                if response.status_code >= 400:
                    raise ScanError(f'Page returned HTTP {response.status_code}.')
                content_type = response.headers.get('Content-Type', '').lower()
                if content_type and not any(t in content_type for t in ('text/html', 'application/xhtml+xml', 'text/plain')):
                    raise ScanError('The URL did not return an HTML document.')
                length = response.headers.get('Content-Length')
                if length:
                    try:
                        if int(length) > MAX_RESPONSE_BYTES:
                            raise ScanError('Response exceeds the 2 MiB safety limit.')
                    except ValueError:
                        pass
                chunks = bytearray()
                for chunk in response.iter_content(chunk_size=16 * 1024):
                    if not chunk:
                        continue
                    if len(chunks) + len(chunk) > MAX_RESPONSE_BYTES:
                        raise ScanError('Response exceeds the 2 MiB safety limit.')
                    chunks.extend(chunk)
                return bytes(chunks)
        finally:
            session.close()
    raise ScanError('Too many redirects.')


def finding(rule, severity, title, el, impact, fix, wcag='', classification='automated', line=None):
    return {'rule': rule, 'severity': severity, 'title': title, 'element': str(el)[:300],
            'impact': impact, 'fix': fix, 'wcag': wcag,
            'classification': classification, 'line': line or ''}


def _accessible_name(element, soup) -> str:
    labelledby = element.get('aria-labelledby')
    if labelledby:
        parts = []
        for ident in labelledby.split():
            referenced = soup.find(id=ident)
            if referenced:
                parts.append(referenced.get_text(' ', strip=True))
        if parts:
            return ' '.join(parts).strip()
    aria = element.get('aria-label')
    if aria and aria.strip():
        return aria.strip()
    title = element.get('title')
    if title and title.strip():
        return title.strip()
    if element.name == 'input' and element.get('type', '').lower() in ('button', 'submit', 'reset'):
        return (element.get('value') or '').strip()
    text = element.get_text(' ', strip=True)
    if text:
        return text
    for image in element.find_all('img'):
        alt = image.get('alt')
        if alt and alt.strip():
            return alt.strip()
    if element.name == 'input' and element.get('id'):
        label = soup.find('label', attrs={'for': element['id']})
        if label:
            return label.get_text(' ', strip=True)
    if element.name in ('input', 'select', 'textarea'):
        parent = element.find_parent('label')
        if parent:
            return parent.get_text(' ', strip=True)
    return ''


def _parse_color(value: str):
    value = value.strip().lower()
    named = {'black': (0, 0, 0), 'white': (255, 255, 255), 'red': (255, 0, 0),
             'green': (0, 128, 0), 'blue': (0, 0, 255), 'yellow': (255, 255, 0),
             'gray': (128, 128, 128), 'grey': (128, 128, 128)}
    if value in named:
        return named[value]
    m = re.fullmatch(r'#([0-9a-f]{3}|[0-9a-f]{6})', value)
    if m:
        h = m.group(1)
        if len(h) == 3:
            h = ''.join(c * 2 for c in h)
        return tuple(int(h[i:i+2], 16) for i in (0, 2, 4))
    m = re.fullmatch(r'rgba?\(\s*(\d{1,3})\s*,\s*(\d{1,3})\s*,\s*(\d{1,3})(?:\s*,\s*[\d.]+)?\s*\)', value)
    if m:
        vals = tuple(int(m.group(i)) for i in (1, 2, 3))
        if all(v <= 255 for v in vals):
            return vals
    return None


def _contrast_ratio(fg, bg):
    def lum(rgb):
        channels = [v / 255 for v in rgb]
        linear = [v / 12.92 if v <= 0.04045 else ((v + 0.055) / 1.055) ** 2.4 for v in channels]
        return .2126 * linear[0] + .7152 * linear[1] + .0722 * linear[2]
    a, b = sorted((lum(fg), lum(bg)), reverse=True)
    return (a + .05) / (b + .05)


def scan_html(text, source='HTML'):
    soup = BeautifulSoup(text, 'html.parser')
    findings = []
    html = soup.find('html')
    lang = (html.get('lang', '') if html else '').strip()
    if not lang or not re.fullmatch(r'[A-Za-z]{2,8}(?:-[A-Za-z0-9]{1,8})*', lang):
        findings.append(finding('HTML-LANG', 'serious', 'Missing or invalid document language', html or 'html',
            'Assistive technology may use incorrect pronunciation rules.', 'Add a valid BCP 47 language tag, such as <html lang="en">.', '3.1.1'))
    if not soup.title or not soup.title.get_text(strip=True):
        findings.append(finding('DOC-TITLE', 'serious', 'Missing page title', '<title>',
            'Users need a concise page title to orient themselves.', 'Add a descriptive <title>.', '2.4.2'))
    for image in soup.find_all('img'):
        if not image.has_attr('alt'):
            findings.append(finding('IMG-ALT', 'serious', 'Image lacks alt attribute', image,
                'Non-text content may be unavailable to screen-reader users.', 'Add meaningful alt text, or alt="" for decorative images.', '1.1.1'))
    for control in soup.find_all(['input', 'select', 'textarea']):
        if control.name == 'input' and control.get('type', '').lower() in ('hidden', 'submit', 'button', 'reset', 'image'):
            continue
        if not _accessible_name(control, soup):
            findings.append(finding('NAME-CONTROL', 'serious', 'Form control lacks detectable accessible name', control,
                'Users may not know the control purpose.', 'Add a visible label, aria-label, or valid aria-labelledby reference.', '4.1.2'))
    for action in soup.find_all(['a', 'button']):
        if not _accessible_name(action, soup):
            findings.append(finding('NAME-ACTION', 'serious', 'Link or button has no detectable accessible name', action,
                'The action cannot be identified.', 'Provide visible text or an accessible name.', '4.1.2'))
    headings = soup.find_all(re.compile(r'^h[1-6]$'))
    previous = 0
    for heading in headings:
        level = int(heading.name[1])
        if previous and level > previous + 1:
            findings.append(finding('HEADING-SKIP', 'moderate', 'Heading level is skipped', heading,
                'Structural navigation may be confusing.', 'Use a logical heading outline.', '1.3.1'))
        previous = level
    known = {'aria-label','aria-labelledby','aria-describedby','aria-hidden','aria-expanded','aria-controls','aria-current','aria-live','aria-atomic','aria-busy','aria-checked','aria-disabled','aria-pressed','aria-selected','aria-haspopup','aria-required','aria-invalid','aria-roledescription','aria-valuemin','aria-valuemax','aria-valuenow','aria-valuetext','aria-multiline','aria-placeholder','aria-autocomplete','aria-orientation','aria-level','aria-posinset','aria-setsize','aria-modal','aria-errormessage','aria-details','aria-keyshortcuts','aria-relevant','aria-flowto','aria-owns','aria-activedescendant','aria-colcount','aria-colindex','aria-colspan','aria-rowcount','aria-rowindex','aria-rowspan','aria-braillelabel','aria-brailleroledescription'}
    roles = {'alert','alertdialog','application','article','banner','blockquote','button','caption','cell','checkbox','code','columnheader','combobox','complementary','contentinfo','definition','deletion','dialog','directory','document','emphasis','feed','figure','form','generic','grid','gridcell','group','heading','img','insertion','link','list','listbox','listitem','log','main','marquee','math','menu','menubar','menuitem','menuitemcheckbox','menuitemradio','meter','navigation','none','note','option','paragraph','presentation','progressbar',' radio','radio','radiogroup','region','row','rowgroup','rowheader','scrollbar','search','searchbox','separator','slider','spinbutton','status','strong','subscript','superscript','switch','tab','table','tablist','tabpanel','term','textbox','timer','toolbar','tooltip','tree','treegrid','treeitem'}
    for element in soup.find_all(True):
        role = element.get('role')
        if role and any(token not in roles for token in role.split()):
            findings.append(finding('ARIA-ROLE', 'moderate', 'Unrecognized ARIA role', element,
                'Assistive technology behavior may be unpredictable.', 'Use a valid WAI-ARIA role or remove it.', '4.1.2'))
        for attr in element.attrs:
            if attr.startswith('aria-') and attr not in known:
                findings.append(finding('ARIA-ATTRIBUTE', 'minor', 'Potentially unrecognized ARIA attribute', element,
                    'The attribute may not have the intended semantics.', 'Verify the attribute against the current WAI-ARIA specification.', '4.1.2'))
    for table in soup.find_all('table'):
        rows = table.find_all('tr')
        if table.find('th') is None and rows and any(len(row.find_all(['td','th'])) > 1 for row in rows):
            findings.append(finding('TABLE-HEADERS', 'serious', 'Data table lacks header cells', table,
                'Relationships between data and headers may be lost.', 'Use th elements and appropriate scope; layout tables need human review.', '1.3.1'))
        elif table.find('th') and any(not header.get('scope') for header in table.find_all('th')):
            findings.append(finding('TABLE-SCOPE', 'moderate', 'Table headers lack detectable scope', table,
                'Header relationships may be ambiguous.', 'Add scope="col" or scope="row" where appropriate.', '1.3.1'))
    # Conservative contrast check: only flag explicit foreground/background pairs
    # on the same element. CSS inheritance, images, gradients and alpha blending need rendering.
    for element in soup.find_all(True):
        declarations = {}
        for part in (element.get('style') or '').split(';'):
            if ':' in part:
                key, value = part.split(':', 1)
                declarations[key.strip().lower()] = value.strip()
        fg, bg = _parse_color(declarations.get('color', '')), _parse_color(declarations.get('background-color', ''))
        if fg and bg:
            ratio = _contrast_ratio(fg, bg)
            if ratio < 4.5:
                findings.append(finding('CONTRAST-INLINE', 'serious', f'Potential low text contrast ({ratio:.2f}:1)', element,
                    'Text may not meet the WCAG AA contrast threshold of 4.5:1 for normal text.',
                    'Increase foreground/background contrast. Large text may use a 3:1 threshold; verify rendered colors.',
                    '1.4.3', classification='heuristic'))
    weight_total = sum(WEIGHTS.get(item['severity'], 1) for item in findings)
    score = max(0, round(100 - weight_total, 1))
    return {'source': source, 'pages_scanned': 1, 'findings': findings, 'score': score, 'weights': WEIGHTS,
            'manual_review': ['Keyboard operation and visible focus', 'Screen-reader meaning and reading order',
            'Dynamic content and JavaScript names', 'Zoom and reflow', 'Captions and audio alternatives',
            'Context-dependent alternative text', 'Computed CSS contrast, gradients, images, opacity and large-text thresholds']}


def _robots_parser(start_url: str) -> urllib.robotparser.RobotFileParser:
    parsed = urllib.parse.urlsplit(start_url)
    robots_url = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, '/robots.txt', '', ''))
    parser = urllib.robotparser.RobotFileParser()
    parser.set_url(robots_url)
    try:
        body = _fetch(robots_url)
        parser.parse(body.decode('utf-8', 'replace').splitlines())
    except ScanError as exc:
        # A missing robots file is treated as no published restrictions; unsafe
        # destinations and network failures still fail closed in _fetch.
        if 'HTTP 404' in str(exc):
            parser.parse([])
        else:
            raise ScanError('Could not safely retrieve robots.txt; scan aborted.') from exc
    return parser


def scan_url(url, pages=1):
    origin = safe_url(url)
    canonical_origin = (origin.scheme.lower(), origin.netloc.lower())
    robots = _robots_parser(url)
    session_reports = []
    visited = set()
    current = url
    for page_index in range(min(max(1, int(pages)), 20)):
        parsed = safe_url(current)
        if (parsed.scheme.lower(), parsed.netloc.lower()) != canonical_origin:
            break
        normalized = urllib.parse.urlunsplit((parsed.scheme.lower(), parsed.netloc.lower(), parsed.path or '/', parsed.query, ''))
        if normalized in visited:
            break
        if not robots.can_fetch('Myriad-AccessCheck', normalized):
            if not session_reports:
                raise ScanError('robots.txt disallows scanning this page.')
            break
        if visited:
            time.sleep(1)
        body = _fetch(normalized)
        visited.add(normalized)
        html = body.decode('utf-8', 'replace')
        page_source = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path or '/', '', ''))
        session_reports.append(scan_html(html, page_source))
        next_url = None
        soup = BeautifulSoup(html, 'html.parser')
        for anchor in soup.find_all('a', href=True):
            candidate = urllib.parse.urljoin(normalized, anchor['href'])
            try:
                candidate_parsed = safe_url(candidate)
            except ScanError:
                continue
            if ((candidate_parsed.scheme.lower(), candidate_parsed.netloc.lower()) == canonical_origin
                    and candidate not in visited and not candidate_parsed.fragment
                    and not candidate_parsed.query and robots.can_fetch('Myriad-AccessCheck', candidate)):
                next_url = candidate
                break
        if not next_url:
            break
        current = next_url
    findings = [item for report in session_reports for item in report['findings']]
    page_count = len(session_reports)
    score = max(0, round(100 - sum(WEIGHTS.get(item['severity'], 1) for item in findings) / max(1, page_count), 1))
    safe_source = urllib.parse.urlunsplit((origin.scheme, origin.netloc, origin.path or '/', '', ''))
    return {'source': safe_source, 'pages_scanned': page_count, 'findings': findings, 'score': score,
            'weights': WEIGHTS, 'manual_review': session_reports[0]['manual_review'] if session_reports else []}
