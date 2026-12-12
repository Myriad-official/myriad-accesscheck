# Myriad AccessCheck

**Make the web accessible to everyone.** A lightweight Flask application for conservative, static-HTML accessibility checks.

## Setup

```bash
python3 -m venv .venv
# macOS/Linux
source .venv/bin/activate
# Windows PowerShell: .venv\\Scripts\\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
python app.py
```

Open http://127.0.0.1:5000. The development server binds to loopback by default. Do not expose Flask's development server directly to the public internet.

## Features

- Scan a public HTTP(S) URL or upload an HTML file (maximum 2 MiB).
- Optional same-origin sequential crawl (maximum 20 pages, one-second delay between pages).
- SQLite scan history and JSON, CSV, and standalone HTML exports.
- Checks document language/title, image alternative text, detectable names for common controls and actions, heading-level jumps, selected ARIA attributes/roles, table headers, and limited inline foreground/background contrast pairs.
- Manual-review checklist for behavior that static parsing cannot reliably determine.

The scanner does not execute JavaScript, render CSS, submit forms, authenticate, or access content behind controls. It cannot assess the complete accessibility tree or certify WCAG conformance.

## URL scanning safety

- Only HTTP(S) URLs are accepted. URL credentials, malformed URLs, non-public IPs, and hostnames with any private/reserved DNS answer are rejected.
- DNS results are pinned to the actual TCP connection for each request; HTTPS certificate validation and SNI still use the requested hostname. Environment proxy variables are ignored.
- Redirects are followed manually, limited to five hops, and must remain on the original scheme and authority.
- Requests use connect/read timeouts, streaming reads, a 2 MiB decoded-body cap, and no automatic redirects.
- `robots.txt` is fetched before scanning and its disallow rules are honored. If it cannot be safely retrieved (except HTTP 404), the scan fails closed.
- Only same-origin links are considered. Query-string links and fragment links are not crawled.

Application-level checks are not a replacement for network egress controls. For a hosted deployment, run the scanner in an isolated worker/container with outbound firewall rules that deny private, loopback, link-local, metadata, and internal network ranges. Keep the app behind a reverse proxy with request-rate limits. Do not use it to bypass authentication, CAPTCHAs, robots restrictions, paywalls, or access controls.

## Application security and configuration

- POST forms require a per-session CSRF token.
- Session cookies are HttpOnly and SameSite=Lax; Secure is enabled in production.
- Security headers include a restrictive Content Security Policy, frame denial, MIME sniffing protection, and a strict referrer policy.
- The database uses parameterized SQL, bounded source strings, and explicitly closed connections.
- In production set `ACCESSCHECK_ENV=production`, `SECRET_KEY` to a randomly generated secret of at least 32 characters, and `ACCESSCHECK_DB` to a persistent writable path. Serve only over HTTPS. HSTS is enabled in production.
- `SECRET_KEY` is generated randomly at process start in development; this invalidates sessions after a restart. A production secret is mandatory.

Example secret generation:

```bash
python -c 'import secrets; print(secrets.token_urlsafe(48))'
```

For a production deployment, use a production WSGI server (for example Gunicorn or Waitress), a reverse proxy, persistent storage for SQLite, and network-level egress restrictions. The built-in in-memory app has no distributed rate limiter; enforce request limits at the proxy or platform.

## Results, score, and limitations

Findings include rule IDs, severity, WCAG guidance, impact, and suggested fixes. The score is a heuristic based on weighted automated findings, clamped to 0–100; it is **not** a WCAG percentage, compliance grade, or certification.

Contrast detection is deliberately limited to explicit `color` and `background-color` pairs in the same element's inline `style` attribute. It does not calculate the browser's computed style, inheritance, CSS selectors, opacity, gradients, background images, or large-text thresholds. Findings are labeled heuristic and must be verified in a browser.

Meaningful alternative text, keyboard and screen-reader behavior, focus visibility, dynamic content, zoom/reflow, captions, and context-dependent meaning require human testing. ARIA validation is a limited static check, not a complete validator.

## Testing

```bash
python -m unittest discover -s tests -v
```

The suite includes scanner edge cases, DNS-answer validation, CSRF enforcement, response headers, upload flow, and exports. Install `requirements.txt` before running all tests. Some network-safety behavior should additionally be verified in an isolated integration environment with controlled DNS and HTTP fixtures.

## License

MIT.
