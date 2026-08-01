# VulnShop — OWASP Top 10 Practice Lab

A deliberately vulnerable shopping website for hands-on security practice.
**For local/isolated training use only. Never expose this on the open internet
without a network barrier (VPN, firewall, or a hosting platform's private-preview
mode) in front of it — it is broken on purpose.**

## Quick start (local)

```bash
cd vulnshop
python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

Visit http://127.0.0.1:5000

Seed accounts (all passwords are intentionally weak/reused):
| username | password | role  |
|----------|----------|-------|
| admin    | admin123 | admin |
| alice    | alice123 | user  |
| bob      | bob123   | user  |

Delete `vulnshop.db` any time to reset the database to the seed data.

---

## Lab walkthrough — OWASP Top 10 (2021)

### A01: Broken Access Control
- **IDOR:** log in as `alice`, place an order, note the URL `/order/<id>`. Now
  change the number to view **bob's** order (and its card number) with no
  ownership check.
- **Forced browsing to admin:** try visiting `/admin` while logged in as a
  normal user (blocked) vs. as `admin` (works) — then see A07 below for how to
  forge the session instead of logging in honestly.
- **IDOR API:** hit `/api/user/1`, `/api/user/2`, `/api/user/3` — no auth
  required, full user records including card numbers leak.

### A02: Cryptographic Failures
- Passwords are hashed with unsalted MD5 (`/admin` shows the hashes — crack
  them with `hashcat -m 0` or an online MD5 lookup).
- Card numbers are stored and displayed in plaintext (`/admin`, `/order/<id>`,
  `/api/user/<id>`).

### A03: Injection
- **Login bypass (SQLi):** on `/login`, username: `admin' --` and any
  password logs you in as `admin` without knowing the real password.
- **Search SQLi:** `/search?q=x' UNION SELECT id,username,password,role FROM users--`
  (adjust column count to `products` — good exercise in blind/UNION-based
  injection). Try `sqlmap -u "http://127.0.0.1:5000/search?q=test"` too.
- **Stored XSS:** on any product page, submit a review containing
  `<script>alert(document.cookie)</script>` — it fires for every visitor.

### A04: Insecure Design
- No rate limiting or lockout on `/login` — brute force `bob`'s password with
  Burp Intruder or Hydra.
- `/reset-password` "token" is just the current epoch-minute — guessable in
  under 60 seconds, not scoped to a user, not sent through any verified
  channel.
- No CSRF token anywhere, including `/checkout` — craft an auto-submitting
  HTML form on another origin to place orders on a logged-in victim's behalf.

### A05: Security Misconfiguration
- `debug=True` in `app.py` — trigger any unhandled exception (e.g. malformed
  SQLi in `/search`) and see the interactive Werkzeug debugger / stack trace.
- Default admin credentials shipped in the seed data.
- Database errors are returned directly to the client in `/search`.

### A06: Vulnerable and Outdated Components
- See the note at the bottom of `requirements.txt` for pinning a deliberately
  old Flask/Werkzeug/Jinja2 version with a known CVE for a component-scanning
  exercise (run `pip-audit` or `safety check` against it).

### A07: Identification and Authentication Failures
- `app.secret_key` is a weak, hardcoded string committed to source — if an
  attacker learns/guesses it, they can **forge a signed session cookie**
  claiming `role: admin` without ever logging in. Try it with `flask-unsign`.
- No session expiry, no re-auth for sensitive actions, no MFA.

### A08: Software and Data Integrity Failures
- The shopping cart is stored client-side as a **pickled, base64-encoded
  cookie** (`cart`). Unpickling untrusted data can lead to remote code
  execution. Try crafting a malicious pickle payload (e.g. with a
  `__reduce__` gadget) and setting it as the `cart` cookie value.

### A09: Security Logging and Monitoring Failures
- Nothing is logged anywhere: failed logins, admin access, IDOR attempts, XSS
  submissions — all silent. As an exercise, add logging (e.g. Python
  `logging` + a SIEM-friendly format) for auth events and compare before/after
  visibility into an attack.

### A10: Server-Side Request Forgery (SSRF)
- `/profile` → "Set avatar from URL" fetches **any URL you give it, from the
  server itself**. Try pointing it at `http://127.0.0.1:5000/admin` or an
  internal-only address to see the server make the request on your behalf.

---

## Suggested tools to practice with
- **Burp Suite** — intercept/repeat requests for IDOR, SQLi, CSRF, brute force.
- **OWASP ZAP** — automated scan against the running app.
- **sqlmap** — automate the SQLi in `/search` and `/login`.
- **hashcat / John the Ripper** — crack the MD5 hashes from `/admin`.
- **flask-unsign** — forge/crack the Flask session cookie (A07).

---

## Deploying it so you (or classmates) can reach it over the internet

I can't provision a public domain or hosting account for you directly, but
here are the fastest **free** routes — pick one:

### Option 1 — Render.com (easiest, free web service tier)
1. Push this folder to a new GitHub repo (private is fine).
2. On https://render.com → New → Web Service → connect the repo.
3. Build command: `pip install -r requirements.txt`
   Start command: `python app.py`
4. Render gives you a free `https://<your-app>.onrender.com` URL.
5. **Important:** set the service visibility to private/or add HTTP basic
   auth in front of it (Render supports this) so random internet users don't
   stumble onto a deliberately-hackable app.

### Option 2 — Railway.app (free trial credits)
Same flow as Render: connect repo, it auto-detects the `Dockerfile` included
here, gives you a `*.up.railway.app` subdomain.

### Option 3 — Run locally + ngrok/Cloudflare Tunnel (best for solo practice)
```bash
python app.py
# in another terminal
ngrok http 5000
```
This gives you a temporary public URL and you keep full control — recommend
this one while you're actively attacking your own app, so it isn't sitting
open when you're not using it.

### Free domain name
If you want a real `.free` domain pointing at whichever host you choose,
Freenom-style free-domain services have become unreliable/discontinued; a
more dependable no-cost option is a subdomain from your host itself
(`*.onrender.com`, `*.up.railway.app`) or a free subdomain from
**js.org**, **is-a.dev**, or **eu.org** if you want something more custom —
all just point DNS at your Render/Railway URL.

**Reminder:** whichever option you pick, don't leave this reachable by the
public internet unattended — add basic auth, an IP allowlist, or only turn
the tunnel on while you're actively practicing.
