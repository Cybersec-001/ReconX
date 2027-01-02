from flask import Flask, render_template, request, send_file, redirect, url_for, flash, session
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from flask_sqlalchemy import SQLAlchemy
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.security import generate_password_hash, check_password_hash
import jwt
from functools import wraps
from datetime import datetime, timedelta

from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Preformatted
from reportlab.lib.styles import getSampleStyleSheet
from xml.sax.saxutils import escape
import io

import requests
import whois
import ipinfo
import shodan
import os
from dotenv import load_dotenv
import re
import json
import time
import secrets
import socket
import ipaddress
from urllib.parse import urlparse
from flask import abort
from bs4 import BeautifulSoup
import urllib3
urllib3.disable_warnings()

# Load API Keys and Config
load_dotenv()
SHODAN_API_KEY = os.getenv("SHODAN_API_KEY")
IPINFO_ACCESS_TOKEN = os.getenv("IPINFO_ACCESS_TOKEN")

# SECRET_KEY is required - no insecure fallback.
SECRET_KEY = os.getenv("SECRET_KEY")
if not SECRET_KEY:
    raise RuntimeError(
        "SECRET_KEY is not set. Generate one with `python generate_secret_key.py` "
        "or copy .env.example to .env and fill it in."
    )

# Admin user is created on first run only when BOTH are set.
ADMIN_USERNAME = os.getenv("ADMIN_USERNAME")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD")

# Optional API keys (features degrade gracefully when unset)
VIRUSTOTAL_API_KEY = os.getenv('VIRUSTOTAL_API_KEY')
HIBP_API_KEY = os.getenv('HIBP_API_KEY')
CENSYS_API_ID = os.getenv('CENSYS_API_ID')
CENSYS_API_SECRET = os.getenv('CENSYS_API_SECRET')

# Initialize Flask App
app = Flask(__name__, static_folder="static")
app.config['SECRET_KEY'] = SECRET_KEY
app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv('DATABASE_URL', 'sqlite:///users.db').replace('postgres://', 'postgresql://', 1)
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Lax', SESSION_COOKIE_SECURE=os.getenv('RENDER') == 'true', MAX_CONTENT_LENGTH=16384)
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(hours=1)
# Off by default: upstream errors can carry URLs and API keys in their text.
app.config['DEBUG_DETAILS'] = os.getenv('RECONX_DEBUG_DETAILS', 'false').strip().lower() in ('1', 'true', 'yes')

# Initialize extensions
db = SQLAlchemy(app)

@app.context_processor
def csrf_context():
    def csrf_token():
        if '_csrf' not in session:
            session['_csrf'] = secrets.token_urlsafe(32)
        return session['_csrf']
    return {'csrf_token': csrf_token}

@app.before_request
def protect_forms():
    if request.method == 'POST':
        supplied = request.form.get('csrf_token', '')
        expected = session.get('_csrf', '')
        if not expected or not secrets.compare_digest(supplied, expected):
            abort(400, 'Form expired. Reload and try again.')

@app.after_request
def set_security_headers(response):
    # A browser left to guess a response's type can run a text file as a
    # script, and another site can frame these pages unless it is told not
    # to. The admin actions are forms, so a framed click is a real risk.
    response.headers.setdefault('X-Content-Type-Options', 'nosniff')
    response.headers.setdefault('X-Frame-Options', 'DENY')
    response.headers.setdefault('Referrer-Policy', 'no-referrer')
    return response

login_manager = LoginManager(app)
login_manager.login_view = 'login'

# Rate limiting
limiter = Limiter(
    app=app,
    key_func=get_remote_address,
    default_limits=["200 per day", "50 per hour"]
)

# Failed logins per username. The limiter above is per IP; this stops one
# account being guessed from many addresses.
LOGIN_MAX_FAILURES = 5
LOGIN_LOCKOUT_SECONDS = 300
_login_failures = {}


def _login_locked(username):
    entry = _login_failures.get(username)
    return bool(entry) and entry[1] > time.time()


LOGIN_MAX_TRACKED = 500


def _prune_login_failures(now=None):
    """Forget usernames that are no longer locked or were last seen long ago."""
    now = time.time() if now is None else now
    for name, entry in list(_login_failures.items()):
        count, until = entry[0], entry[1]
        last_seen = entry[2] if len(entry) > 2 else now
        if (until and until <= now) or now - last_seen > LOGIN_LOCKOUT_SECONDS:
            _login_failures.pop(name, None)


def _evict_oldest_login_failures(overflow, now):
    """Make room when every entry is too recent for the age-based prune.

    Unlocked names go first, oldest attempt first. A locked name is dropped
    only when nothing else is left, because forgetting a lockout would hand
    the guesser their attempts back.
    """
    if overflow <= 0:
        return

    def last_seen(entry):
        return entry[2] if len(entry) > 2 else 0

    unlocked = sorted((item for item in _login_failures.items() if not item[1][1]),
                      key=lambda item: last_seen(item[1]))
    for name, _entry in unlocked[:overflow]:
        _login_failures.pop(name, None)
        overflow -= 1
    if overflow <= 0:
        return
    locked = sorted((item for item in _login_failures.items() if item[1][1]),
                    key=lambda item: item[1][1])
    for name, _entry in locked[:overflow]:
        _login_failures.pop(name, None)


def _register_login_failure(username):
    now = time.time()
    if username not in _login_failures and len(_login_failures) >= LOGIN_MAX_TRACKED:
        _prune_login_failures(now)
        # The prune drops only entries nobody has touched for a while. When the
        # table is full of recent attempts it is still full, so the cap used to
        # be no cap at all: make room here.
        _evict_oldest_login_failures(len(_login_failures) - LOGIN_MAX_TRACKED + 1, now)
    entry = _login_failures.get(username)
    count = entry[0] if entry else 0
    count += 1
    until = 0
    if count >= LOGIN_MAX_FAILURES:
        until = now + LOGIN_LOCKOUT_SECONDS
        count = 0
    _login_failures[username] = (count, until, now)


# User Model
class User(UserMixin, db.Model):
    __tablename__ = 'users'  # Explicitly set table name
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(120), nullable=False)
    api_key = db.Column(db.String(120), unique=True, nullable=True)
    is_active = db.Column(db.Boolean, default=True, nullable=False)
    is_admin = db.Column(db.Boolean, default=False, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    last_login = db.Column(db.DateTime, nullable=True)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

@login_manager.user_loader
def load_user(user_id):
    # Flask-Login passes the value returned by User.get_id() (the primary key as a string)
    try:
        user = User.query.get(int(user_id))
    except (ValueError, TypeError):
        return None
    # A deactivated account must not keep browsing on an existing session.
    return user if user is not None and user.is_active else None

# Create tables if they do not exist (never drop existing data)
with app.app_context():
    db.create_all()

    # Create admin user on first run, only when credentials are provided via env
    if ADMIN_USERNAME and ADMIN_PASSWORD:
        if not User.query.filter_by(username=ADMIN_USERNAME).first():
            admin = User(
                username=ADMIN_USERNAME,
                is_admin=True,
                created_at=datetime.utcnow()
            )
            admin.set_password(ADMIN_PASSWORD)
            db.session.add(admin)
            db.session.commit()
    else:
        app.logger.warning(
            "ADMIN_USERNAME/ADMIN_PASSWORD not set - no admin user created. "
            "You can still register a normal account; set both variables to enable the admin panel."
        )

# Token Required Decorator
def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.args.get('token')
        if not token:
            token = request.headers.get('X-API-Token')

        if not token:
            return {'message': 'Token is missing'}, 401

        try:
            data = jwt.decode(token, app.config['SECRET_KEY'], algorithms=["HS256"])
            current_user = User.query.get(data['user_id'])
            # A deactivated account keeps its old token otherwise.
            if current_user is None or not current_user.is_active:
                return {'message': 'Token is invalid'}, 401
        except Exception:
            return {'message': 'Token is invalid'}, 401

        return f(current_user, *args, **kwargs)
    return decorated

# Initialize APIs (optional - routes report a clear error when a key is missing)
shodan_api = shodan.Shodan(SHODAN_API_KEY) if SHODAN_API_KEY else None
ipinfo_handler = ipinfo.getHandler(IPINFO_ACCESS_TOKEN) if IPINFO_ACCESS_TOKEN else None

# WHOIS Lookup
def get_whois_data(domain):
    try:
        w = whois.whois(domain)
        # Format the output nicely
        result = []
        for key, value in w.items():
            if value:
                if isinstance(value, (list, tuple)):
                    value = ', '.join(str(v) for v in value if v)
                result.append(f"{key}: {value}")
        return '\n'.join(result)
    except Exception as e:
        return lookup_failed('whois lookup', e)

# Email Validation
def validate_email(email):
    # fullmatch, not match with ^...$: "$" also matches before a trailing
    # newline, so "user@example.com\n" used to pass as valid.
    pattern = r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}'
    if re.fullmatch(pattern, email):
        return "Valid email format. This does not verify mailbox existence or ownership."
    else:
        return "Invalid email format."

# Website Title Extraction
def public_target(url):
    parsed = urlparse(url)
    if parsed.scheme not in ('http', 'https') or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError('Use a public HTTP or HTTPS URL without credentials.')
    try:
        port = parsed.port
    except ValueError:
        # urlparse raises on a port that is not a number, and that message
        # ('could not be cast to integer') used to reach the person typing.
        raise ValueError('Only standard web ports are supported.') from None
    if port not in (None, 80, 443):
        raise ValueError('Only standard web ports are supported.')
    try:
        addresses = socket.getaddrinfo(parsed.hostname, port or (443 if parsed.scheme == 'https' else 80))
    except socket.gaierror:
        raise ValueError('Host could not be resolved.') from None
    if not addresses or any(not ipaddress.ip_address(item[4][0]).is_global for item in addresses):
        raise ValueError('Private, local and reserved addresses are not allowed.')
    return url

def get_website_title(url):
    if not url.startswith(('http://', 'https://')):
        url = 'https://' + url
    try:
        public_target(url)
    except ValueError as exc:
        # A refused target has a reason worth showing (private address, odd
        # port, credentials in the URL). A host we cannot resolve keeps the
        # catch-all line below, which already describes that case.
        if str(exc) == 'Host could not be resolved.':
            return 'Website title unavailable. Use a public HTTP/HTTPS URL; private addresses are blocked.'
        return str(exc)
    try:
        # Redirects are not followed; every outbound target must be checked.
        with requests.get(url, timeout=5, allow_redirects=False, stream=True) as response:
            response.raise_for_status()
            if response.is_redirect:
                return 'Website redirects. Enter its final public URL.'
            content = next(response.iter_content(65536), b'').decode('utf-8', errors='replace')
        title = BeautifulSoup(content, 'html.parser').title
        return title.get_text(strip=True)[:300] if title else 'No title found'
    except Exception:
        return 'Website title unavailable. Use a public HTTP/HTTPS URL; private addresses are blocked.'

# IP Geolocation
def get_ip_geolocation(ip):
    if not IPINFO_ACCESS_TOKEN:
        return "IPinfo unavailable: API token is not configured."
    try:
        response = requests.get('https://api.ipinfo.io/lite/' + ip,
            headers={'Authorization': 'Bearer ' + IPINFO_ACCESS_TOKEN}, timeout=8)
        if response.status_code == 404:
            return 'IPinfo has no record for this address.'
        if response.status_code == 429:
            return 'IPinfo rate limit reached. Try again later.'
        if response.status_code in (401, 403):
            return 'IPinfo access unavailable. Check the configured token.'
        response.raise_for_status()
        payload = response.json()
        allowed = ['ip', 'asn', 'as_name', 'as_domain', 'country_code',
            'country', 'continent_code', 'continent']
        result = {key: payload[key] for key in allowed if key in payload}
        result['source'] = 'IPinfo Lite (country and ASN only; no city-level location)'
        return result
    except Exception:
        return 'IPinfo source unavailable or timed out. Try again later.'

# Shodan API Scan
def get_shodan_scan(ip):
    if shodan_api is None:
        return "Shodan lookup unavailable: SHODAN_API_KEY is not set."
    try:
        host = shodan_api.host(ip)
        # A record without a port says nothing about a service; it used to be
        # rendered as "None/tcp" in the report.
        services = sorted({f"{item.get('port')}/{item.get('transport', 'tcp')}"
                           for item in host.get('data', []) if item.get('port')})
        return {
            'ip': host.get('ip_str'),
            'organization': host.get('org'),
            'isp': host.get('isp'),
            'asn': host.get('asn'),
            'location': ', '.join(part for part in
                [host.get('city'), host.get('country_name')] if part) or 'Unknown',
            'hostnames': host.get('hostnames', []),
            'open_ports': sorted(host.get('ports', [])),
            'services': services,
            'last_indexed': host.get('last_update'),
            'source': 'Shodan indexed intelligence (passive; no packets sent to the target)'
        }
    except shodan.APIError as e:
        return lookup_failed('shodan lookup', e)
    except Exception as e:
        # An unexpected payload shape must not take the whole scan down; the
        # other sources degrade to a message, and so does this one.
        return lookup_failed('shodan lookup', e)

def get_censys_data(domain):
    """Get domain information from Censys"""
    try:
        headers = {
            'Accept': 'application/json',
        }
        auth = (CENSYS_API_ID, CENSYS_API_SECRET)
        response = requests.get(
            f'https://search.censys.io/api/v2/hosts/search?q={domain}',
            headers=headers,
            auth=auth,
            timeout=10
        )
        if response.status_code == 200:
            return response.json()
        return "No Censys data available"
    except Exception as e:
        return lookup_failed('censys lookup', e, 'Censys Error')

def get_hibp_breaches(email):
    """Check if email has been involved in any breaches using HIBP"""
    try:
        headers = {
            'hibp-api-key': HIBP_API_KEY,
            'User-Agent': 'Recon-X-Tool'
        }
        response = requests.get(
            f'https://haveibeenpwned.com/api/v3/breachedaccount/{email}',
            headers=headers,
            timeout=10
        )
        if response.status_code == 200:
            return response.json()
        elif response.status_code == 404:
            return "No breaches found"
        return "Unable to check breaches"
    except Exception as e:
        return lookup_failed('hibp lookup', e, 'HIBP Error')

def get_crt_subdomains(domain):
    """Get SSL certificate subdomains from crt.sh"""
    try:
        response = requests.get(f'https://crt.sh/?q=%.{domain}&output=json', timeout=10)
        if response.status_code == 429:
            return 'crt.sh is rate limiting; try again in a minute.'
        if response.status_code == 200:
            # crt.sh rows are loose: a row can arrive without name_value, or
            # not be an object at all. One bad row used to lose the whole list.
            names = set()
            try:
                rows = response.json()
            except ValueError:
                # crt.sh answers 200 with an HTML error page now and then; that
                # is an unreadable answer, not an outage.
                return 'crt.sh sent a reply that could not be read; try again in a minute.'
            for item in rows:
                value = item.get('name_value') if isinstance(item, dict) else None
                if not value:
                    continue
                names.update(name.strip().lower() for name in str(value).splitlines() if name.strip())
            return sorted(names)[:100] or "No subdomain data available"
        return "No subdomain data available"
    except Exception as e:
        return "Certificate source unavailable or timed out. Try again later."

def get_virustotal_data(domain):
    """Get domain information from VirusTotal"""
    try:
        headers = {
            'x-apikey': VIRUSTOTAL_API_KEY
        }
        response = requests.get(
            f'https://www.virustotal.com/api/v3/domains/{domain}',
            headers=headers,
            timeout=10
        )
        if response.status_code == 200:
            return response.json()
        return "No VirusTotal data available"
    except Exception as e:
        return lookup_failed('virustotal lookup', e, 'VirusTotal Error')

def get_wayback_urls(domain):
    """Get historical URLs from Wayback Machine"""
    try:
        response = requests.get(
            f'https://web.archive.org/cdx/search/cdx?url=*.{domain}&output=json&collapse=urlkey&limit=100',
            timeout=10
        )
        if response.status_code == 429:
            return 'The archive is rate limiting; try again in a minute.'
        if response.status_code == 200:
            try:
                data = response.json()
            except ValueError:
                # Same for the archive: a 200 with a page instead of JSON is
                # an answer we cannot read, not a source that is down.
                return 'The archive sent a reply that could not be read; try again in a minute.'
            # A CDX response is a header row followed by one row per capture,
            # and a row can arrive short. One short row used to raise and lose
            # every URL in the answer.
            if not isinstance(data, list):
                return "No Wayback Machine data available"
            urls = {row[2] for row in data[1:]
                    if isinstance(row, (list, tuple)) and len(row) > 2 and row[2]}
            return sorted(urls)[:100] if urls else "No historical URLs found"
        return "No Wayback Machine data available"
    except Exception as e:
        return "Archive source unavailable or timed out. Try again later."

def log_failure(kind, exc):
    """Log a failure with a short reference for the user.

    The traceback is written only when RECONX_DEBUG_DETAILS is on, because an
    upstream error can carry URLs and keys in its message.
    """
    reference = secrets.token_hex(4)
    if app.config.get('DEBUG_DETAILS'):
        app.logger.exception("%s failed [%s]", kind, reference)
    else:
        app.logger.warning("%s failed [%s]: %s", kind, reference, type(exc).__name__)
    return reference


def lookup_failed(kind, exc, prefix='Error'):
    """User-facing text for a failed lookup: a reference, never the upstream message."""
    reference = log_failure(kind, exc)
    return f"{prefix}: lookup failed (ref {reference})"


# Routes
@app.route('/')
def landing():
    return render_template('landing.html')

@app.route('/health')
@limiter.exempt
def health():
    """Liveness plus a database read, so a broken deploy is visible to uptime checks."""
    try:
        User.query.limit(1).all()
    except Exception as exc:
        log_failure('health check', exc)
        return {'status': 'degraded', 'database': 'error'}, 503
    return {'status': 'ok', 'database': 'ok'}

@app.route('/demo')
def demo():
    return render_template('result.html', demo_mode=True,
        whois_data='Sample domain: example.com\nReserved for documentation and examples.\nIllustrative result, not a live WHOIS query.',
        email_validation='hello@example.com: valid email format (sample). This does not verify mailbox ownership.',
        website_title='Example Domain (sample)',
        ip_geolocation='Optional API key required for live geolocation.',
        shodan_scan='Optional Shodan key required. ReconX reads indexed intelligence; it does not run port scans.',
        subdomains=['www.example.com (illustrative)'],
        wayback_urls=['https://example.com/ (illustrative)'])

def within_scan_budget(deadline, step, *args):
    """Run one lookup, or skip it once the scan's budget is spent.

    The check is between calls, so a single slow source can still run past
    the budget; what it stops is seven of them adding up.
    """
    if time.monotonic() >= deadline:
        return 'Skipped: the scan ran out of time. Run it again to retry this source.'
    return step(*args)


@app.route("/workspace", methods=["GET", "POST"])
@login_required
@limiter.limit("100 per hour")
def index():
    if request.method == "POST":
        if not current_user.is_active:
            flash("Your account has been deactivated")
            return redirect(url_for('login'))

        domain = request.form.get("domain", "").strip()
        email = request.form.get("email", "").strip()
        url = request.form.get("url", "").strip()
        ip = request.form.get("ip", "").strip()

        if not all([domain, email, url, ip]):
            return render_template("index.html", error="All fields are required")

        if not re.fullmatch(r'(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}', domain):
            return render_template('index.html', error='Enter a domain name only, such as example.com.'), 400
        try:
            if not ipaddress.ip_address(ip).is_global:
                raise ValueError()
        except ValueError:
            return render_template('index.html', error='Enter a public IP address.'), 400
        if len(email) > 254 or len(url) > 2048:
            return render_template('index.html', error='Input is too long.'), 400

        try:
            # Get all scan results
            deadline = time.monotonic() + SCAN_BUDGET_SECONDS
            whois_data = within_scan_budget(deadline, get_whois_data, domain)
            email_validation = within_scan_budget(deadline, validate_email, email)
            website_title = within_scan_budget(deadline, get_website_title, url)
            ip_geolocation = within_scan_budget(deadline, get_ip_geolocation, ip)
            shodan_scan = within_scan_budget(deadline, get_shodan_scan, ip)
            subdomains = within_scan_budget(deadline, get_crt_subdomains, domain)
            wayback_urls = within_scan_budget(deadline, get_wayback_urls, domain)

            # Store all results in session
            store_results_in_session(
                whois_data, email_validation, website_title,
                ip_geolocation, shodan_scan, subdomains, wayback_urls
            )

            return render_template("result.html",
                               whois_data=whois_data,
                               email_validation=email_validation,
                               website_title=website_title,
                               ip_geolocation=ip_geolocation,
                               shodan_scan=shodan_scan,
                               subdomains=subdomains,
                               wayback_urls=wayback_urls)
        except Exception as exc:
            reference = log_failure('scan', exc)
            return render_template(
                "index.html",
                error=f"The scan could not be completed (ref {reference}). Try again in a moment."), 500

    return render_template("index.html")

@app.route("/register", methods=["GET", "POST"])
@limiter.limit("3 per minute")
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password")

        if not re.fullmatch(r'[a-zA-Z0-9_-]{3,40}', username) or not 10 <= len(password) <= 128:
            flash('Use a 3-40 character username (letters, numbers, _ or -) and a 10-128 character password.')
            return render_template('register.html'), 400
        if User.query.filter_by(username=username).first():
            flash("Username already exists")
            return render_template("register.html")

        if password != confirm_password:
            flash("Passwords do not match")
            return render_template("register.html")

        user = User(username=username)
        user.set_password(password)
        db.session.add(user)
        db.session.commit()

        flash("Registration successful! Please login.", "success")
        return redirect(url_for("login"))

    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute")
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if username and _login_locked(username):
            # Say how long the wait is, in the page and in Retry-After.
            until = _login_failures[username][1]
            wait = max(1, int(until - time.time()) + 1)
            flash(f'Too many wrong passwords for this account. Try again in {wait} seconds.')
            return render_template('login.html'), 429, {'Retry-After': str(wait)}

        user = User.query.filter_by(username=username).first()
        if user and user.check_password(password):
            if not user.is_active:
                flash("Your account has been deactivated")
                return render_template("login.html")

            _login_failures.pop(username, None)
            # PERMANENT_SESSION_LIFETIME only applies to permanent sessions.
            session.permanent = True
            login_user(user)
            user.last_login = datetime.utcnow()
            db.session.commit()

            token = jwt.encode({
                'user_id': user.id,
                'exp': datetime.utcnow() + timedelta(days=1)
            }, app.config['SECRET_KEY'])
            session['token'] = token

            if user.is_admin:
                return redirect(url_for('admin'))
            return redirect(url_for('index'))

        if username:
            _register_login_failure(username)
        flash('Invalid username or password')
    return render_template("login.html")

@app.route("/logout")
@login_required
def logout():
    # Drop the cached scan report too, so signing out leaves nothing behind
    # for the next person on this browser.
    report_id = session.pop('report_id', None)
    scan_reports.pop(report_id, None)
    logout_user()
    session.pop('token', None)
    return redirect(url_for('login'))

@app.route("/admin")
@login_required
def admin():
    if not current_user.is_admin:
        flash("Access denied")
        return redirect(url_for("index"))

    users = User.query.order_by(User.id).all()  # oldest first, so the list does not shuffle
    return render_template("admin.html", users=users)

@app.route("/admin/user/<int:user_id>/toggle", methods=["POST"])
@login_required
def toggle_user(user_id):
    if not current_user.is_admin:
        flash("Access denied")
        return redirect(url_for("index"))

    user = User.query.get_or_404(user_id)
    if user.id == current_user.id:
        flash("You cannot deactivate your own account")
        return redirect(url_for("admin"))
    if ADMIN_USERNAME and user.username == ADMIN_USERNAME:
        flash("Cannot modify admin user")
        return redirect(url_for("admin"))

    user.is_active = not user.is_active
    db.session.commit()
    flash(f"User {user.username} {'activated' if user.is_active else 'deactivated'}")
    return redirect(url_for("admin"))

@app.route("/admin/user/<int:user_id>/delete", methods=["POST"])
@login_required
def delete_user(user_id):
    if not current_user.is_admin:
        flash("Access denied")
        return redirect(url_for("index"))

    user = User.query.get_or_404(user_id)
    if user.id == current_user.id:
        flash("You cannot delete your own account")
        return redirect(url_for("admin"))
    if ADMIN_USERNAME and user.username == ADMIN_USERNAME:
        flash("Cannot delete admin user")
        return redirect(url_for("admin"))

    db.session.delete(user)
    db.session.commit()
    # their cached scan reports must not outlive the account
    for report_id, payload in list(scan_reports.items()):
        if payload[0] == user_id:
            scan_reports.pop(report_id, None)
    flash(f"User {user.username} deleted")
    return redirect(url_for("admin"))

@app.route("/download_pdf", methods=["GET"])
@login_required
@limiter.limit("5 per minute")
def download_pdf():
    try:
        # Get all data from session
        report = session.get('report_id')
        # A cached report stops being useful once its TTL is up, so drop the
        # expired ones before this request looks its own report up.
        prune_scan_reports()
        payload = scan_reports.get(report, (None, {}))
        if not payload[0] or payload[0] != current_user.id:
            flash('No report available. Run a new scan.')
            return redirect(url_for('index'))
        data = payload[1]
        whois_data = data.get('whois_data')
        email_validation = data.get('email_validation')
        website_title = data.get('website_title')
        ip_geolocation = data.get('ip_geolocation')
        shodan_scan = data.get('shodan_scan')
        subdomains = data.get('subdomains')
        wayback_urls = data.get('wayback_urls')

        # A scan can come back with some sources missing (a lookup failed or was
        # skipped). Export what we have rather than refusing the whole report.
        if not any([whois_data, email_validation, website_title, ip_geolocation,
                    shodan_scan, subdomains, wayback_urls]):
            flash("No scan data available. Please perform a scan first.")
            return redirect(url_for('index'))

        buffer = io.BytesIO()
        document = SimpleDocTemplate(buffer, pagesize=letter, rightMargin=50,
            leftMargin=50, topMargin=50, bottomMargin=50)
        styles = getSampleStyleSheet()
        story = [Paragraph('ReconX Intelligence Report', styles['Title']),
            Paragraph('Generated: ' + datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC'), styles['Normal']),
            Paragraph('Researcher: ' + escape(current_user.username), styles['Normal']),
            Spacer(1, 20)]
        for title, value in [('WHOIS Information', whois_data), ('Email format', email_validation),
                ('Website title', website_title), ('IP geolocation', ip_geolocation),
                ('Shodan indexed intelligence', shodan_scan), ('Certificate subdomains', subdomains),
                ('Historical URLs', wayback_urls)]:
            story.append(Paragraph(title, styles['Heading2']))
            if value in (None, {}, [], ''):
                lines = ['No data returned.']
            else:
                text = json.dumps(value, indent=2, default=str) if isinstance(value, (dict, list)) else str(value)
                lines = text.splitlines() or ['No data returned.']
            for line in lines:
                story.append(Paragraph(escape(line), styles['BodyText']))
            story.append(Spacer(1, 14))
        story.append(Paragraph('Only investigate systems you own or have permission to assess. '
            'External-source results can be incomplete; email format does not verify mailbox ownership.', styles['Normal']))
        document.build(story)
        buffer.seek(0)

        return send_file(
            buffer,
            download_name='recon_x_report.pdf',
            as_attachment=True,
            mimetype='application/pdf'
        )

    except Exception as exc:
        log_failure('pdf report', exc)
        flash("Could not generate the PDF report. Try again.")
        return redirect(url_for('index'))

# Bounded temporary report cache. Gunicorn uses one worker on the demo host.
scan_reports = {}
REPORT_TTL_SECONDS = 2 * 60 * 60
# A scan makes seven external calls, each with its own timeout. Without a
# budget the page can sit for a minute or more; past this, the sources
# still to run are skipped and the report says so.
SCAN_BUDGET_SECONDS = 25


def prune_scan_reports(now=None):
    """Drop cached reports nobody is going to download any more."""
    now = time.time() if now is None else now
    for report_id, payload in list(scan_reports.items()):
        stored_at = payload[2] if len(payload) > 2 else now
        if now - stored_at > REPORT_TTL_SECONDS:
            scan_reports.pop(report_id, None)


def store_results_in_session(whois_data, email_validation, website_title, ip_geolocation, shodan_scan, subdomains, wayback_urls):
    scan_reports.pop(session.get('report_id'), None)
    prune_scan_reports()
    while len(scan_reports) >= 50:
        scan_reports.pop(next(iter(scan_reports)))
    report_id = secrets.token_urlsafe(24)
    scan_reports[report_id] = (current_user.id, dict(whois_data=whois_data,
        email_validation=email_validation, website_title=website_title,
        ip_geolocation=ip_geolocation, shodan_scan=shodan_scan,
        subdomains=subdomains, wayback_urls=wayback_urls), time.time())
    session['report_id'] = report_id

if __name__ == "__main__":
    # Debug stays OFF unless FLASK_DEBUG is explicitly enabled (never enable it in production)
    debug_mode = os.getenv("FLASK_DEBUG", "false").strip().lower() in ("1", "true", "yes")
    app.run(debug=debug_mode)
