import os
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from myriad_accesscheck.scanner import (
    ScanError, _PinnedHTTPConnection, _accessible_name, _contrast_ratio, safe_url, scan_html,
)
from bs4 import BeautifulSoup


class ScannerTests(unittest.TestCase):
    def test_alt_attribute(self):
        report = scan_html('<html lang="en"><title>x</title><img alt=""><img src="x">')
        self.assertEqual(sum(f['rule'] == 'IMG-ALT' for f in report['findings']), 1)

    def test_aria_labelledby_missing_reference_does_not_crash(self):
        report = scan_html('<html lang="en"><title>x</title><button aria-labelledby="missing"></button>')
        self.assertTrue(any(f['rule'] == 'NAME-ACTION' for f in report['findings']))

    def test_aria_labelledby_valid_reference(self):
        soup = BeautifulSoup('<span id="label">Open menu</span><button aria-labelledby="label"></button>', 'html.parser')
        self.assertEqual(_accessible_name(soup.button, soup), 'Open menu')

    def test_labelled_controls(self):
        report = scan_html('<html lang="en"><title>x</title><label for="a">Name</label><input id="a"><input>')
        self.assertEqual(sum(f['rule'] == 'NAME-CONTROL' for f in report['findings']), 1)

    def test_button_input_value_is_name(self):
        soup = BeautifulSoup('<input type="submit" value="Send">', 'html.parser')
        self.assertEqual(_accessible_name(soup.input, soup), 'Send')

    def test_heading_skip(self):
        report = scan_html('<html lang="en"><title>x</title><h1>x</h1><h3>y</h3>')
        self.assertTrue(any(f['rule'] == 'HEADING-SKIP' for f in report['findings']))

    def test_invalid_language(self):
        report = scan_html('<html lang="not a language"><title>x</title></html>')
        self.assertTrue(any(f['rule'] == 'HTML-LANG' for f in report['findings']))

    def test_table_headers(self):
        report = scan_html('<html lang="en"><title>x</title><table><tr><td>a</td><td>b</td></tr></table>')
        self.assertTrue(any(f['rule'] == 'TABLE-HEADERS' for f in report['findings']))

    def test_inline_contrast(self):
        report = scan_html('<html lang="en"><title>x</title><p style="color:#777;background-color:#fff">Text</p>')
        self.assertTrue(any(f['rule'] == 'CONTRAST-INLINE' for f in report['findings']))

    def test_contrast_ratio(self):
        self.assertAlmostEqual(_contrast_ratio((0, 0, 0), (255, 255, 255)), 21.0, places=2)

    def test_empty_malformed_html(self):
        self.assertEqual(scan_html('<div><img')['pages_scanned'], 1)
        self.assertIsInstance(scan_html(''), dict)

    def test_rejects_unsafe_schemes_and_hosts(self):
        for url in ('ftp://example.com', 'http://user:pass@example.com', 'http://localhost', 'http://127.0.0.1'):
            with self.subTest(url=url), self.assertRaises(ScanError):
                safe_url(url)

    @patch('urllib3.util.connection.create_connection')
    def test_pinned_connection_uses_validated_ip(self, connect):
        connection = _PinnedHTTPConnection('example.test', 80, pinned_ip='93.184.216.34')
        connection._new_conn()
        self.assertEqual(connect.call_args.args[0], ('93.184.216.34', 80))

    @patch('myriad_accesscheck.scanner.socket.getaddrinfo')
    def test_rejects_mixed_public_and_private_dns_answers(self, resolver):
        resolver.return_value = [
            (2, 1, 6, '', ('93.184.216.34', 80)),
            (2, 1, 6, '', ('127.0.0.1', 80)),
        ]
        with self.assertRaises(ScanError):
            safe_url('http://example.test')


class FlaskAppTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        try:
            import app as flask_app
        except ModuleNotFoundError as exc:
            if exc.name == 'flask':
                self.skipTest('Install requirements.txt to run Flask integration tests.')
            raise
        from pathlib import Path
        self.module = flask_app
        self.original_db = flask_app.DB_PATH
        flask_app.DB_PATH = Path(self.tempdir.name) / 'test.sqlite3'
        flask_app.app.config.update(TESTING=True)
        self.client = flask_app.app.test_client()

    def tearDown(self):
        self.module.DB_PATH = self.original_db
        self.tempdir.cleanup()

    def _csrf(self):
        response = self.client.get('/')
        with self.client.session_transaction() as sess:
            return sess['_csrf_token']

    def test_post_requires_csrf(self):
        response = self.client.post('/', data={'url': 'https://example.com'})
        self.assertEqual(response.status_code, 400)

    def test_security_headers(self):
        response = self.client.get('/')
        self.assertEqual(response.headers['X-Content-Type-Options'], 'nosniff')
        self.assertEqual(response.headers['X-Frame-Options'], 'DENY')
        self.assertIn("frame-ancestors 'none'", response.headers['Content-Security-Policy'])

    def test_export_rejects_unknown_format(self):
        self.assertEqual(self.client.get('/report/1/xml').status_code, 404)

    def test_upload_flow_and_export(self):
        token = self._csrf()
        response = self.client.post('/', data={
            'csrf_token': token, 'mode': 'upload',
            'html': ( __import__('io').BytesIO(b'<html lang="en"><title>ok</title></html>'), 'sample.html'),
        }, content_type='multipart/form-data')
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'Report', response.data)
        self.assertEqual(self.client.get('/report/1/json').status_code, 200)
        self.assertEqual(self.client.get('/report/1/csv').status_code, 200)


if __name__ == '__main__':
    unittest.main()
