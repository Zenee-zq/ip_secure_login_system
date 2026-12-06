import os, re, sqlite3
from pathlib import Path
from functools import wraps
import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError
from flask import Flask, render_template, request, redirect, url_for, session, flash
from flask_wtf.csrf import CSRFProtect

ROOT = Path(__file__).resolve().parent
DB_PATH = ROOT / 'users.db'
app = Flask(__name__)
app.config.update(SECRET_KEY=os.environ.get('SECRET_KEY', 'dev-only-change-this-secret'), SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Lax', SESSION_COOKIE_SECURE=os.environ.get('COOKIE_SECURE', '0') == '1', PERMANENT_SESSION_LIFETIME=1800)
CSRFProtect(app)
hasher = PasswordHasher()

def db_connect():
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    return db

def init_db():
    with db_connect() as db:
        db.execute('''CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, totp_secret TEXT, totp_enabled INTEGER NOT NULL DEFAULT 0)''')

def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please log in first.', 'warning')
            return redirect(url_for('login'))
        return fn(*args, **kwargs)
    return wrapper

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        if not re.fullmatch(r'[A-Za-z0-9_]{3,24}', username):
            flash('Username must be 3–24 characters using letters, numbers or underscores.', 'danger')
        elif not 10 <= len(password) <= 128:
            flash('Password must be between 10 and 128 characters.', 'danger')
        else:
            try:
                with db_connect() as db:
                    db.execute('INSERT INTO users(username, password_hash) VALUES (?, ?)', (username, hasher.hash(password)))
                flash('Account created. You can now log in.', 'success')
                return redirect(url_for('login'))
            except sqlite3.IntegrityError:
                flash('That username is already taken.', 'danger')
    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        with db_connect() as db:
            user = db.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
        valid = False
        if user:
            try:
                hasher.verify(user['password_hash'], password)
                valid = True
            except (VerifyMismatchError, VerificationError):
                pass
        if not valid:
            flash('Invalid username or password.', 'danger')
        else:
            session.clear()
            if user['totp_enabled']:
                session['pending_2fa_user_id'] = user['id']
                return redirect(url_for('verify_2fa'))
            session['user_id'], session['username'] = user['id'], user['username']
            session.permanent = True
            return redirect(url_for('dashboard'))
    return render_template('login.html')

@app.route('/dashboard')
@login_required
def dashboard():
    with db_connect() as db:
        user = db.execute('SELECT * FROM users WHERE id = ?', (session['user_id'],)).fetchone()
    if user is None:
        session.clear()
        return redirect(url_for('login'))
    return render_template('dashboard.html', user=user)

@app.route('/logout', methods=['POST'])
@login_required
def logout():
    session.clear()
    flash('You have been logged out.', 'success')
    return redirect(url_for('index'))

@app.route('/setup-2fa', methods=['GET', 'POST'])
@login_required
def setup_2fa():
    with db_connect() as db:
        user = db.execute('SELECT * FROM users WHERE id = ?', (session['user_id'],)).fetchone()
    if user['totp_enabled']:
        flash('2FA is already enabled.', 'info')
        return redirect(url_for('dashboard'))
    if 'pending_totp_secret' not in session:
        session['pending_totp_secret'] = pyotp.random_base32()
    secret = session['pending_totp_secret']
    if request.method == 'POST':
        code = request.form.get('code', '').strip()
        if pyotp.TOTP(secret).verify(code, valid_window=1):
            with db_connect() as db:
                db.execute('UPDATE users SET totp_secret = ?, totp_enabled = 1 WHERE id = ?', (secret, session['user_id']))
            session.pop('pending_totp_secret', None)
            flash('Two-factor authentication enabled.', 'success')
            return redirect(url_for('dashboard'))
        flash('Invalid code. Try again.', 'danger')
    return render_template('setup_2fa.html', secret=secret)

@app.route('/verify-2fa', methods=['GET', 'POST'])
def verify_2fa():
    uid = session.get('pending_2fa_user_id')
    if not uid:
        return redirect(url_for('login'))
    if request.method == 'POST':
        code = request.form.get('code', '').strip()
        with db_connect() as db:
            user = db.execute('SELECT * FROM users WHERE id = ?', (uid,)).fetchone()
        if user and user['totp_secret'] and pyotp.TOTP(user['totp_secret']).verify(code, valid_window=1):
            session.clear()
            session['user_id'], session['username'] = user['id'], user['username']
            session.permanent = True
            return redirect(url_for('dashboard'))
        flash('Invalid authentication code.', 'danger')
    return render_template('verify_2fa.html')

@app.route('/disable-2fa', methods=['POST'])
@login_required
def disable_2fa():
    with db_connect() as db:
        db.execute('UPDATE users SET totp_secret = NULL, totp_enabled = 0 WHERE id = ?', (session['user_id'],))
    flash('2FA disabled.', 'info')
    return redirect(url_for('dashboard'))

init_db()
if __name__ == '__main__':
    app.run(host='127.0.0.1', port=5000, debug=False)
