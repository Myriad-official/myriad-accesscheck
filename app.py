from __future__ import annotations

import csv
import hmac
import io
import json
import os
import secrets
import sqlite3
from contextlib import contextmanager
from pathlib import Path

from flask import Flask, Response, abort, flash, redirect, render_template, request, session, url_for

from myriad_accesscheck.scanner import MAX_RESPONSE_BYTES, ScanError, scan_html, scan_url


BASE_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get('ACCESSCHECK_DB', str(BASE_DIR / 'scans.db'))).expanduser()
PRODUCTION = os.environ.get('FLASK_ENV', '').lower() == 'production' or os.environ.get('ACCESSCHECK_ENV', '').lower() == 'production'
SECRET_KEY = os.environ.get('SECRET_KEY')
if PRODUCTION and (not SECRET_KEY or len(SECRET_KEY) < 32):
    raise RuntimeError('Production requires a SECRET_KEY of at least 32 characters.')

app = Flask(__name__)
app.secret_key = SECRET_KEY or secrets.token_urlsafe(48)
app.config.update(
    MAX_CONTENT_LENGTH=MAX_RESPONSE_BYTES + 128 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=PRODUCTION,
    PERMANENT_SESSION_LIFETIME=1800,
)


@contextmanager
def db():
    path = Path(DB_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path, timeout=10)
    try:
        connection.execute('PRAGMA busy_timeout = 10000')
        connection.execute('''CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY,
            created TEXT DEFAULT CURRENT_TIMESTAMP,
            source TEXT NOT NULL,
            report TEXT NOT NULL
        )''')
        connection.commit()
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def save(source, report):
    with db() as connection:
        cursor = connection.execute(
            'INSERT INTO scans(source, report) VALUES (?, ?)',
            (str(source)[:2048], json.dumps(report, ensure_ascii=False)),
        )
        return cursor.lastrowid


def csrf_token():
    token = session.get('_csrf_token')
    if not token:
        token = secrets.token_urlsafe(32)
        session['_csrf_token'] = token
    return token


app.jinja_env.globals['csrf_token'] = csrf_token


@app.before_request
def protect_post_requests():
    if request.method == 'POST':
        supplied = request.form.get('csrf_token', '')
        expected = session.get('_csrf_token', '')
        if not supplied or not expected or not hmac.compare_digest(supplied, expected):
            abort(400, description='Invalid or missing CSRF token.')


@app.after_request
def security_headers(response):
    response.headers.setdefault('X-Content-Type-Options', 'nosniff')
    response.headers.setdefault('X-Frame-Options', 'DENY')
    response.headers.setdefault('X-Download-Options', 'noopen')
    response.headers.setdefault('Referrer-Policy', 'strict-origin-when-cross-origin')
    response.headers.setdefault('Permissions-Policy', 'camera=(), microphone=(), geolocation=()')
    response.headers.setdefault('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'")
    response.headers.setdefault('Cache-Control', 'no-store')
    if PRODUCTION:
        response.headers.setdefault('Strict-Transport-Security', 'max-age=31536000; includeSubDomains')
    return response


@app.errorhandler(413)
def too_large(_error):
    flash('The uploaded request is too large. HTML files are limited to 2 MiB.', 'error')
    return redirect(url_for('home'))


@app.route('/', methods=['GET', 'POST'])
def home():
    report = None
    sid = None
    if request.method == 'POST':
        try:
            if request.form.get('mode') == 'upload':
                uploaded = request.files.get('html')
                data = uploaded.read(MAX_RESPONSE_BYTES + 1) if uploaded else b''
                if not uploaded or not uploaded.filename or not data or len(data) > MAX_RESPONSE_BYTES:
                    raise ScanError('Choose a non-empty HTML file no larger than 2 MiB.')
                report = scan_html(data.decode('utf-8', 'replace'), 'Uploaded HTML')
                sid = save('Uploaded HTML', report)
            else:
                target = request.form.get('url', '').strip()
                try:
                    pages = int(request.form.get('pages', '1'))
                except (TypeError, ValueError):
                    raise ScanError('Maximum pages must be a number between 1 and 20.')
                if not 1 <= pages <= 20:
                    raise ScanError('Maximum pages must be between 1 and 20.')
                report = scan_url(target, pages)
                sid = save(report.get('source', target), report)
        except ScanError as exc:
            flash(str(exc), 'error')
        except Exception:
            app.logger.exception('Unexpected scan failure')
            flash('The scan could not be completed. Check the URL or uploaded HTML and try again.', 'error')
    with db() as connection:
        history = connection.execute(
            'SELECT id, created, source FROM scans ORDER BY id DESC LIMIT 10'
        ).fetchall()
    return render_template('index.html', report=report, history=history, sid=sid)


@app.route('/report/<int:sid>/<fmt>')
def export(sid, fmt):
    if fmt not in ('html', 'json', 'csv'):
        abort(404)
    with db() as connection:
        row = connection.execute('SELECT source, report FROM scans WHERE id=?', (sid,)).fetchone()
    if not row:
        abort(404)
    source, raw_report = row
    try:
        report = json.loads(raw_report)
    except (TypeError, json.JSONDecodeError):
        abort(500)
    if fmt == 'json':
        return Response(json.dumps(report, indent=2, ensure_ascii=False), mimetype='application/json',
                        headers={'Content-Disposition': 'attachment; filename="accesscheck-report.json"'})
    if fmt == 'csv':
        output = io.StringIO(newline='')
        writer = csv.writer(output)
        writer.writerow(['rule', 'severity', 'title', 'element', 'line', 'impact', 'fix', 'classification', 'wcag'])
        for item in report.get('findings', []):
            writer.writerow([item.get(key, '') for key in ('rule', 'severity', 'title', 'element', 'line', 'impact', 'fix', 'classification', 'wcag')])
        return Response(output.getvalue(), mimetype='text/csv',
                        headers={'Content-Disposition': 'attachment; filename="accesscheck-report.csv"'})
    return render_template('export.html', report=report, source=source)


if __name__ == '__main__':
    app.run(host=os.environ.get('HOST', '127.0.0.1'), port=int(os.environ.get('PORT', '5000')), debug=False)
