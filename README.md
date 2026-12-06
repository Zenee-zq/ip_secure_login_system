# Secure Login System

A beginner-friendly cybersecurity mini project built with Flask, SQLite, Argon2 password hashing and optional TOTP two-factor authentication.

## Features
- User registration and login
- Argon2 password hashing (no plain-text password storage)
- Username and password validation
- Parameterized SQL queries to help prevent SQL injection
- Session-based authentication, protected dashboard and logout
- Optional TOTP two-factor authentication
- CSRF protection on forms

## Run on Windows
1. Open a terminal in this folder.
2. Create a virtual environment: `py -m venv .venv`
3. Activate it: `.venv\\Scripts\\Activate.ps1` (PowerShell) or `.venv\\Scripts\\activate.bat` (Command Prompt).
4. Install packages: `py -m pip install -r requirements.txt`
5. Set a session secret in PowerShell: `$env:SECRET_KEY = "replace-with-a-long-random-secret"`
6. Run: `py app.py`
7. Visit `http://127.0.0.1:5000`.

The `users.db` database is created automatically and is excluded from Git.

## Test
1. Register a username and a password of at least 10 characters.
2. Log in and verify the dashboard appears.
3. Log out, then try `/dashboard`; you should be redirected to login.
4. Log in and choose Set up 2FA. Add the displayed key to a TOTP authenticator app and enter its six-digit code.
5. Log out and log in again to test the second factor.

## Project structure
```text
Secure_Login_System/
├── app.py
├── requirements.txt
├── README.md
├── .gitignore
├── templates/
│   ├── base.html
│   ├── index.html
│   ├── register.html
│   ├── login.html
│   ├── dashboard.html
│   ├── setup_2fa.html
│   └── verify_2fa.html
└── static/
    └── style.css
```

## Security note
This is an educational local project, not a production-ready authentication service. A real deployment needs HTTPS, a strong random secret key, rate limiting, secure account recovery and a production WSGI server. Do not test with passwords you use elsewhere.
