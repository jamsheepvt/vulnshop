"""
VulnShop - A Deliberately Vulnerable Shopping Website
=======================================================
FOR SECURITY TRAINING / PRACTICE PURPOSES ONLY.
Do NOT deploy this on a public server without authentication/network restrictions
in front of it (it is intentionally broken).

Maps to OWASP Top 10 (2021):
  A01 Broken Access Control        -> /order/<id> IDOR, /admin role check
  A02 Cryptographic Failures       -> plaintext passwords & card numbers
  A03 Injection                    -> SQLi in /login and /search
  A04 Insecure Design               -> no brute-force protection, guessable reset token
  A05 Security Misconfiguration     -> debug=True, verbose errors, default admin creds
  A06 Vulnerable/Outdated Components-> see requirements.txt notes
  A07 Identification & Auth Failures-> weak/predictable session cookie, no lockout
  A08 Software & Data Integrity     -> pickle-based cart cookie (insecure deserialization)
  A09 Security Logging & Monitoring -> no logging of auth events at all
  A10 SSRF                          -> /profile/avatar-from-url fetches arbitrary URLs
"""

import sqlite3
import pickle
import base64
import hashlib
import os
import time
import urllib.request

from flask import Flask, request, render_template, redirect, url_for, make_response, g, session

DB_PATH = os.path.join(os.path.dirname(__file__), "vulnshop.db")

app = Flask(__name__)
# A05 / A07: weak, hardcoded, guessable secret key committed to source
app.secret_key = "supersecret123"


# ----------------------------------------------------------------------------
# Database helpers
# ----------------------------------------------------------------------------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exception=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    fresh = not os.path.exists(DB_PATH)
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            password TEXT,          -- A02: stored in plaintext/MD5, not properly hashed
            email TEXT,
            role TEXT DEFAULT 'user',
            card_number TEXT,       -- A02: stored in plaintext
            avatar_url TEXT
        );

        CREATE TABLE IF NOT EXISTS products (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT,
            description TEXT,
            price REAL,
            image TEXT
        );

        CREATE TABLE IF NOT EXISTS reviews (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            product_id INTEGER,
            username TEXT,
            comment TEXT             -- A03/XSS: rendered unescaped
        );

        CREATE TABLE IF NOT EXISTS orders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            items TEXT,
            total REAL,
            address TEXT,
            card_number TEXT
        );
        """
    )
    if fresh:
        # A05: default admin credentials shipped in the seed data
        cur.execute(
            "INSERT INTO users (username, password, email, role, card_number) VALUES (?,?,?,?,?)",
            ("admin", md5("admin123"), "admin@vulnshop.test", "admin", "4111111111111111"),
        )
        cur.execute(
            "INSERT INTO users (username, password, email, role, card_number) VALUES (?,?,?,?,?)",
            ("alice", md5("alice123"), "alice@vulnshop.test", "user", "4222222222222222"),
        )
        cur.execute(
            "INSERT INTO users (username, password, email, role, card_number) VALUES (?,?,?,?,?)",
            ("bob", md5("bob123"), "bob@vulnshop.test", "user", "4333333333333333"),
        )

        products = [
            ("Wireless Mouse", "Ergonomic wireless mouse with USB receiver.", 799.00, "mouse.jpg"),
            ("Mechanical Keyboard", "RGB backlit mechanical keyboard, blue switches.", 3499.00, "keyboard.jpg"),
            ("USB-C Hub", "7-in-1 USB-C hub with HDMI and card reader.", 1899.00, "hub.jpg"),
            ("Laptop Stand", "Aluminium adjustable laptop stand.", 1299.00, "stand.jpg"),
            ("Webcam 1080p", "Full HD webcam with built-in mic.", 2199.00, "webcam.jpg"),
            ("Noise Cancelling Headphones", "Over-ear ANC headphones, 30h battery.", 5999.00, "headphones.jpg"),
        ]
        cur.executemany(
            "INSERT INTO products (name, description, price, image) VALUES (?,?,?,?)", products
        )

        cur.execute(
            "INSERT INTO orders (user_id, items, total, address, card_number) VALUES (?,?,?,?,?)",
            (2, "Wireless Mouse x1", 799.00, "12 MG Road, Kochi", "4222222222222222"),
        )
        cur.execute(
            "INSERT INTO orders (user_id, items, total, address, card_number) VALUES (?,?,?,?,?)",
            (3, "Mechanical Keyboard x1", 3499.00, "45 Park Street, Kolkata", "4333333333333333"),
        )
    conn.commit()
    conn.close()


def md5(s):
    # A02: weak, unsalted hash used for "password protection"
    return hashlib.md5(s.encode()).hexdigest()


# ----------------------------------------------------------------------------
# Cart via cookie -- A08 Insecure Deserialization (pickle)
# ----------------------------------------------------------------------------
def get_cart():
    raw = request.cookies.get("cart")
    if not raw:
        return []
    try:
        # VULNERABLE: unpickling untrusted, user-controlled cookie data.
        # A malicious cookie can execute arbitrary code on the server.
        data = pickle.loads(base64.b64decode(raw))
        return data
    except Exception:
        return []


def set_cart_cookie(resp, cart):
    raw = base64.b64encode(pickle.dumps(cart)).decode()
    resp.set_cookie("cart", raw)
    return resp


# ----------------------------------------------------------------------------
# Routes
# ----------------------------------------------------------------------------
@app.route("/")
def index():
    db = get_db()
    products = db.execute("SELECT * FROM products").fetchall()
    return render_template("index.html", products=products, user=session.get("username"))


@app.route("/search")
def search():
    # A03 SQL Injection: query string concatenated directly into SQL.
    # Try:  ' OR '1'='1
    q = request.args.get("q", "")
    db = get_db()
    query = "SELECT * FROM products WHERE name LIKE '%" + q + "%'"
    try:
        results = db.execute(query).fetchall()
        error = None
    except Exception as e:
        results = []
        error = str(e)  # A05: verbose DB errors leaked to the client
    return render_template("search.html", products=results, q=q, error=error)


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        db = get_db()

        # A03 SQL Injection in the login form itself.
        # Try username:  admin' --   with any password.
        query = "SELECT * FROM users WHERE username = '{}' AND password = '{}'".format(
            username, md5(password) if not username.count("'") else password
        )
        # NOTE: kept intentionally naive/inconsistent to make the injection reachable
        query = "SELECT * FROM users WHERE username = '%s' AND password = '%s'" % (
            username,
            md5(password),
        )
        try:
            user = db.execute(query).fetchone()
        except Exception as e:
            user = None
            error = "DB error: %s" % e

        # A04/A07: no rate limiting, no account lockout, no delay -> brute-forceable
        if user:
            session["username"] = user["username"]
            session["role"] = user["role"]   # A01: role trusted from DB but never re-checked server-side elsewhere
            session["user_id"] = user["id"]
            return redirect(url_for("index"))
        else:
            error = error or "Invalid credentials"
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


@app.route("/register", methods=["GET", "POST"])
def register():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")  # A04: no password strength policy enforced
        email = request.form.get("email", "")
        db = get_db()
        try:
            db.execute(
                "INSERT INTO users (username, password, email, role) VALUES (?,?,?,?)",
                (username, md5(password), email, "user"),
            )
            db.commit()
            return redirect(url_for("login"))
        except Exception as e:
            error = str(e)
    return render_template("register.html", error=error)


@app.route("/product/<int:pid>", methods=["GET", "POST"])
def product(pid):
    db = get_db()
    if request.method == "POST":
        comment = request.form.get("comment", "")
        username = session.get("username", "anonymous")
        # A03 Stored XSS: comment stored and later rendered without escaping.
        # Try:  <script>alert(document.cookie)</script>
        db.execute(
            "INSERT INTO reviews (product_id, username, comment) VALUES (?,?,?)",
            (pid, username, comment),
        )
        db.commit()
    p = db.execute("SELECT * FROM products WHERE id=?", (pid,)).fetchone()
    reviews = db.execute("SELECT * FROM reviews WHERE product_id=?", (pid,)).fetchall()
    return render_template("product.html", p=p, reviews=reviews, user=session.get("username"))


@app.route("/add-to-cart/<int:pid>")
def add_to_cart(pid):
    db = get_db()
    p = db.execute("SELECT * FROM products WHERE id=?", (pid,)).fetchone()
    cart = get_cart()
    cart.append({"id": p["id"], "name": p["name"], "price": p["price"]})
    resp = make_response(redirect(url_for("cart")))
    return set_cart_cookie(resp, cart)


@app.route("/cart")
def cart():
    items = get_cart()
    total = sum(i["price"] for i in items)
    return render_template("cart.html", items=items, total=total)


@app.route("/checkout", methods=["GET", "POST"])
def checkout():
    # A04/CSRF: no CSRF token on this state-changing form at all.
    if not session.get("username"):
        return redirect(url_for("login"))

    if request.method == "POST":
        address = request.form.get("address", "")
        card_number = request.form.get("card_number", "")
        items = get_cart()
        total = sum(i["price"] for i in items)
        db = get_db()

        # Insert the order
        cursor = db.execute(
            "INSERT INTO orders (user_id, items, total, address, card_number) VALUES (?,?,?,?,?)",
            (
                session["user_id"],
                ", ".join(i["name"] for i in items),
                total,
                address,
                card_number,
            ),
        )
        db.commit()

        # Get the newly created order ID
        order_id = cursor.lastrowid

        # Clear cart and redirect to the order page
        resp = make_response(redirect(url_for("view_order", oid=order_id)))
        resp.set_cookie("cart", "")
        return resp

    return render_template("checkout.html", items=get_cart())


@app.route("/order/<int:oid>")
def view_order(oid):
    # A01 IDOR: any logged-in user (or no one) can view any order by guessing the ID.
    # There is no check that oid belongs to session['user_id'].
    db = get_db()
    order = db.execute("SELECT * FROM orders WHERE id=?", (oid,)).fetchone()
    if not order:
        return "Order not found", 404
    return render_template("order.html", order=order)


@app.route("/admin")
def admin():
    # A01 Broken Access Control: role is read from the session cookie value alone,
    # and the session cookie can be forged because secret_key is weak & hardcoded (A07).
    if session.get("role") != "admin":
        return "Forbidden - admin only", 403
    db = get_db()
    users = db.execute("SELECT * FROM users").fetchall()
    orders = db.execute("SELECT * FROM orders").fetchall()
    return render_template("admin.html", users=users, orders=orders)


@app.route("/api/user/<int:uid>")
def api_user(uid):
    # A01 IDOR + A02: unauthenticated API leaks full user record including
    # plaintext password hash and card number for ANY user id.
    db = get_db()
    u = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    if not u:
        return {"error": "not found"}, 404
    return {
        "id": u["id"],
        "username": u["username"],
        "password_hash": u["password"],
        "email": u["email"],
        "role": u["role"],
        "card_number": u["card_number"],
    }


@app.route("/profile", methods=["GET", "POST"])
def profile():
    if not session.get("username"):
        return redirect(url_for("login"))
    db = get_db()
    if request.method == "POST":
        avatar_url = request.form.get("avatar_url", "")
        if avatar_url:
            # A10 SSRF: server fetches an arbitrary, user-supplied URL.
            # Try: http://127.0.0.1:5000/admin  or a cloud metadata URL in real deployments.
            try:
                req = urllib.request.Request(avatar_url, headers={"User-Agent": "VulnShop"})
                with urllib.request.urlopen(req, timeout=3) as resp:
                    fetched = resp.read(500).decode(errors="replace")
            except Exception as e:
                fetched = "Fetch error: %s" % e
            db.execute(
                "UPDATE users SET avatar_url=? WHERE username=?",
                (avatar_url, session["username"]),
            )
            db.commit()
            return render_template("profile.html", fetched=fetched, avatar_url=avatar_url)
    u = db.execute("SELECT * FROM users WHERE username=?", (session["username"],)).fetchone()
    return render_template("profile.html", fetched=None, avatar_url=u["avatar_url"] if u else None)


@app.route("/reset-password", methods=["GET", "POST"])
def reset_password():
    # A04 Insecure Design: "reset token" is just the epoch minute -- trivially guessable,
    # not tied to the user, not expiring properly, sent to no verified channel.
    message = None
    if request.method == "POST":
        username = request.form.get("username", "")
        token = str(int(time.time()) // 60)
        message = "Your reset token is: %s (in a real attack this would be emailed, but guess it in <60s here)" % token
    return render_template("reset.html", message=message)


if __name__ == "__main__":
    init_db()
    # A05 Security Misconfiguration: debug mode enabled exposes the Werkzeug
    # interactive debugger (remote code execution) on any unhandled exception,
    # and binding to 0.0.0.0 exposes it beyond localhost.
    app.run(host="0.0.0.0", port=8080, debug=True)
