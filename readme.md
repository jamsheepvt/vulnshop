# VulnShop — OWASP Top 10 Practice Lab

A deliberately vulnerable shopping website for learning web application security in a local lab.

## Quick Start

```bash
cd vulnshop
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python app.py
```

On Windows, use `venv\Scripts\activate` to activate the virtual environment.

Open http://127.0.0.1:5000 in your browser.

## Test Accounts

| Username | Password | Role |
|----------|----------|------|
| admin | admin123 | Admin |
| alice | alice123 | User |
| bob | bob123 | User |

## Practice Topics

- Broken Access Control / IDOR
- SQL Injection
- Cross-Site Scripting (XSS)

## Reset the Lab

Stop the application, delete `vulnshop.db`, and restart to restore the seed data.

Use only in a local or isolated training environment. Do not expose this deliberately vulnerable application to the public internet.
