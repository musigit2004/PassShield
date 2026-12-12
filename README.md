# PassShield: Smart & Encrypted Password Manager

PassShield is a production-structured, Zero-Knowledge password manager built with **Flask**, **MySQL**, **Bootstrap 5**, and the **Web Cryptography API + Argon2id (WebAssembly)**.

All encryption, decryption, key derivation, and key wrapping happen strictly inside the user's browser. The server and MySQL database never receive or store plaintext Master Passwords, Encryption Keys, Vault Keys, Recovery Keys, or credential fields (`title`, `username`, `password`, `url`, `notes`, `category`).

---

## Project Structure

```text
PassShield/
├── app.py                     # Flask application factory, CSP & security middleware
├── config.py                  # Environment configuration loader
├── db.py                      # PyMySQL connection & parameterized query helpers
├── init_db.py                 # MySQL schema initializer & default Admin seeder
├── requirements.txt           # Python dependencies
├── .env.example               # Example environment configuration
├── database/
│   └── schema.sql             # MySQL normalized schema (users, vault_items, audit_logs)
├── routes/
│   ├── __init__.py            # RBAC decorators & shared request helpers
│   ├── auth.py                # Zero-knowledge registration, login, recovery APIs
│   ├── vault.py               # Encrypted credential CRUD APIs (owner-isolated)
│   ├── admin.py               # Admin RBAC user status & audit log APIs
│   └── pages.py               # Jinja2 HTML page routes
├── static/
│   ├── css/styles.css         # Custom styles (no inline CSS required)
│   ├── js/
│   │   ├── crypto.js          # Isolated client-side cryptography module
│   │   ├── api.js             # CSRF-aware fetch wrapper
│   │   ├── auth.js            # Login, registration, recovery, lock-screen logic
│   │   ├── vault.js           # Student Vault dashboard, search/filter, auto-lock
│   │   └── admin.js           # Admin panel UI controller
│   └── vendor/                # Local Bootstrap 5 & argon2-browser WASM assets
├── templates/                 # Jinja2 templates (CSP-clean, zero inline scripts)
└── tests/
    ├── conftest.py
    ├── test_backend.py        # Pytest security, RBAC, isolation & header suite
    ├── test_crypto.mjs        # Node.js WebCrypto verification script
    ├── crypto_test.html       # Interactive browser crypto verification page
    └── crypto_test_runner.js
```

---

## Setup Instructions

### 1. Prerequisites
- **Python 3.11+** (tested on Python 3.14)
- **MySQL 8.0+** (running locally or accessible over TCP)
- **Node.js 20+** (optional, for running `tests/test_crypto.mjs`)

### 2. MySQL Database & User Setup

Open a MySQL shell (`mysql -u root -p`) and create the database and dedicated user:

```sql
CREATE DATABASE IF NOT EXISTS passshield CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS 'passshield_user'@'localhost' IDENTIFIED BY 'change-this-db-password';
GRANT ALL PRIVILEGES ON passshield.* TO 'passshield_user'@'localhost';
FLUSH PRIVILEGES;
```

### 3. Windows 10/11 Setup

```powershell
cd PassShield
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

Copy-Item .env.example .env
# Edit .env and set SECRET_KEY, MYSQL_PASSWORD, and optionally DEFAULT_ADMIN_PASSWORD

python init_db.py
python app.py
```

### 4. Ubuntu / Linux Setup

```bash
cd PassShield
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

cp .env.example .env
# Edit .env with nano/vim and set SECRET_KEY and MYSQL_PASSWORD

python3 init_db.py
python3 app.py
```

Open **http://127.0.0.1:5000** in Chrome, Firefox, or Edge.

---

## Default Admin Demo Credentials

`init_db.py` creates a default Admin account using the exact Zero-Knowledge key derivation pipeline (`Argon2id` + `HKDF` + `AES-256-GCM`):

- **Email:** `admin@passshield.local` (or `DEFAULT_ADMIN_EMAIL` in `.env`)
- **Master Password:** `AdminShield!2026#Secure` (or `DEFAULT_ADMIN_PASSWORD` in `.env`)

> Change `DEFAULT_ADMIN_PASSWORD` and `SECRET_KEY` in `.env` before deploying outside local testing.

For Vercel, set `SECRET_KEY` to a persistent, high-entropy environment variable (and
`WTF_CSRF_SECRET_KEY` if using a separate CSRF signing key). Do not rotate either
key between requests; the app rejects production startup when `SECRET_KEY` is missing.

---

## Optional Local HTTPS Testing

To run PassShield over local HTTPS:

1. Generate a self-signed certificate (requires OpenSSL):
   ```bash
   mkdir -p certs
   openssl req -x509 -newkey rsa:4096 -nodes -keyout certs/key.pem -out certs/cert.pem -days 365 -subj "/CN=127.0.0.1"
   ```
2. Update `.env`:
   ```env
   ENABLE_HTTPS=true
   SESSION_COOKIE_SECURE=true
   SSL_CERT_PATH=certs/cert.pem
   SSL_KEY_PATH=certs/key.pem
   ```
3. Restart `python app.py` and visit `https://127.0.0.1:5000`.

---

## Running Tests

### Backend Security & Functional Tests (`pytest`)
```bash
pytest -v
```
This verifies:
- Strict CSP (`script-src 'self' 'wasm-unsafe-eval'`, no `'unsafe-inline'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`
- `HttpOnly` and `SameSite=Lax` session cookies and CSRF enforcement
- Rejection of plaintext secrets on registration/login/vault endpoints
- Zero-Knowledge seeded Admin login
- Email anti-enumeration and brute-force lockout (5 failed attempts -> 15-minute lockout logged to `audit_logs`)
- Owner isolation across student vaults and fresh-IV enforcement on edits
- Admin RBAC enforcement, student deactivation/reactivation blocking, and Recovery Key reset preservation
- 30-minute server session inactivity expiration

### Client-Side Cryptography Verification
Run via Node.js WebCrypto:
```bash
node tests/test_crypto.mjs
```
Or open `tests/crypto_test.html` over a local static server (e.g., `python -m http.server 8080` and navigate to `http://127.0.0.1:8080/tests/crypto_test.html`) to verify **Argon2id WASM** + WebCrypto AES-256-GCM in your browser.
