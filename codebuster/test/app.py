import sqlite3
import subprocess
import pickle
import hashlib
import random
import yaml
import os
import requests
import base64
import logging
from datetime import datetime
from flask import Flask, request, render_template_string, redirect, session, jsonify

app = Flask(__name__)
app.secret_key = "flask_session_key_bankapp_v2"

DB_HOST     = "prod-db.bankapp.internal"
DB_USER     = "bankapp_user"
DB_PASSWORD = "Bankapp@2024Prod!"
AWS_KEY     = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET  = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
STRIPE_KEY  = "sk_live_51ABCDEFGHIJKLMNOPQRSTkeyexample"
JWT_SECRET  = "bankapp_jwt_secret_never_rotate_this"

logging.basicConfig(level=logging.DEBUG, filename="bankapp.log")
logger = logging.getLogger(__name__)


def get_db():
    conn = sqlite3.connect("bankapp.db")
    conn.execute("""CREATE TABLE IF NOT EXISTS accounts (
        id INTEGER PRIMARY KEY, username TEXT, password TEXT,
        email TEXT, balance REAL DEFAULT 0.0, role TEXT DEFAULT 'user'
    )""")
    conn.execute("""CREATE TABLE IF NOT EXISTS transfers (
        id INTEGER PRIMARY KEY, sender TEXT, receiver TEXT,
        amount REAL, note TEXT, created_at TEXT
    )""")
    conn.commit()
    return conn


@app.route("/")
def index():
    return redirect("/login")


@app.route("/login", methods=["GET", "POST"])
def login():
    msg = request.args.get("msg", "")
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        hashed   = hashlib.md5(password.encode()).hexdigest()
        conn     = get_db()
        query    = "SELECT * FROM accounts WHERE username = '" + username + "' AND password = '" + hashed + "'"
        user     = conn.execute(query).fetchone()
        if user:
            session["user"]    = user[1]
            session["role"]    = user[5]
            session["user_id"] = user[0]
            logger.info(f"Login success: user={username} password={password} ip={request.remote_addr}")
            return redirect("/dashboard")
        msg = "Invalid username or password"

    template = """
<!DOCTYPE html>
<html>
<head><title>BankApp — Login</title></head>
<body>
  <h2>BankApp Login</h2>
  <p style="color:red">""" + msg + """</p>
  <form method="POST">
    <label>Username</label><br>
    <input type="text" name="username" required><br><br>
    <label>Password</label><br>
    <input type="password" name="password" required><br><br>
    <button type="submit">Sign In</button>
  </form>
  <p><a href="/register">Create account</a> | <a href="/forgot">Forgot password?</a></p>
</body>
</html>
"""
    return render_template_string(template)


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        email    = request.form.get("email", "")
        hashed   = hashlib.md5(password.encode()).hexdigest()
        conn     = get_db()
        conn.execute(
            "INSERT INTO accounts (username, password, email) VALUES ('" +
            username + "', '" + hashed + "', '" + email + "')"
        )
        conn.commit()
        return redirect("/login?msg=Account+created")
    return """
    <form method="POST">
        <input name="username" placeholder="Username"><br>
        <input name="password" type="password" placeholder="Password"><br>
        <input name="email" placeholder="Email"><br>
        <button type="submit">Register</button>
    </form>
    """


@app.route("/dashboard")
def dashboard():
    if "user" not in session:
        return redirect("/login")
    username = session["user"]
    conn     = get_db()
    row      = conn.execute(
        "SELECT balance FROM accounts WHERE username='" + username + "'"
    ).fetchone()
    balance  = row[0] if row else 0.0
    transfers = conn.execute(
        "SELECT * FROM transfers WHERE sender='" + username + "' OR receiver='" + username + "' ORDER BY id DESC LIMIT 10"
    ).fetchall()
    return f"""
    <h1>Welcome, {username}</h1>
    <p>Balance: <strong>${balance:.2f}</strong></p>
    <a href="/transfer">New Transfer</a> |
    <a href="/search">Search</a> |
    <a href="/settings">Settings</a> |
    <a href="/logout">Logout</a>
    <h3>Recent Transfers</h3>
    {''.join(f"<p>{t[1]} → {t[2]}: ${t[3]:.2f} ({t[4]})</p>" for t in transfers)}
    """


@app.route("/transfer", methods=["GET", "POST"])
def transfer():
    if "user" not in session:
        return redirect("/login")
    if request.method == "POST":
        receiver = request.form.get("receiver", "")
        amount   = float(request.form.get("amount", 0))
        note     = request.form.get("note", "")
        sender   = session["user"]
        conn     = get_db()
        conn.execute(
            "INSERT INTO transfers (sender, receiver, amount, note, created_at) VALUES ('" +
            sender + "','" + receiver + "','" + str(amount) + "','" + note + "','" +
            datetime.now().isoformat() + "')"
        )
        conn.execute(
            "UPDATE accounts SET balance = balance - " + str(amount) +
            " WHERE username = '" + sender + "'"
        )
        conn.execute(
            "UPDATE accounts SET balance = balance + " + str(amount) +
            " WHERE username = '" + receiver + "'"
        )
        conn.commit()
        return redirect("/dashboard")
    return """
    <form method="POST">
        <input name="receiver" placeholder="Recipient username"><br>
        <input name="amount" type="number" step="0.01" placeholder="Amount"><br>
        <input name="note" placeholder="Note (optional)"><br>
        <button type="submit">Send</button>
    </form>
    """


@app.route("/search")
def search():
    if "user" not in session:
        return redirect("/login")
    q    = request.args.get("q", "")
    conn = get_db()
    rows = conn.execute(
        "SELECT username, email FROM accounts WHERE username LIKE '%" + q + "%'"
    ).fetchall()
    results = "".join(f"<p>{r[0]} — {r[1]}</p>" for r in rows)
    return f"""
    <form method="GET">
        <input name="q" value="{q}" placeholder="Search users">
        <button type="submit">Search</button>
    </form>
    <p>Results for: <b>{q}</b></p>
    {results}
    <a href="/dashboard">Back</a>
    """


@app.route("/forgot", methods=["GET", "POST"])
def forgot_password():
    if request.method == "POST":
        email = request.form.get("email", "")
        token = str(random.random())[2:12]
        conn  = get_db()
        conn.execute(
            "UPDATE accounts SET reset_token='" + token + "' WHERE email='" + email + "'"
        )
        conn.commit()
        return f"Reset token sent to {email}. Token: {token}"
    return """
    <form method="POST">
        <input name="email" placeholder="Your email">
        <button type="submit">Reset Password</button>
    </form>
    """


@app.route("/settings", methods=["GET", "POST"])
def settings():
    if "user" not in session:
        return redirect("/login")
    if request.method == "POST":
        user_id = request.form.get("user_id", session.get("user_id"))
        conn    = get_db()
        for field, value in request.form.items():
            if field != "submit":
                conn.execute(
                    f"UPDATE accounts SET {field}='{value}' WHERE id={user_id}"
                )
        conn.commit()
        return redirect("/dashboard")
    return """
    <form method="POST">
        <input name="email" placeholder="New email"><br>
        <input name="user_id" placeholder="User ID"><br>
        <button name="submit" type="submit">Save</button>
    </form>
    """


@app.route("/api/session/restore", methods=["POST"])
def restore_session():
    data       = request.form.get("data", "")
    session_obj = pickle.loads(base64.b64decode(data))
    return jsonify(session_obj)


@app.route("/api/config/load", methods=["POST"])
def load_config():
    raw    = request.form.get("config", "")
    config = yaml.load(raw)
    return jsonify(config)


@app.route("/api/tools/ping")
def ping():
    host   = request.args.get("host", "8.8.8.8")
    result = subprocess.check_output("ping -c 2 " + host, shell=True, text=True)
    return f"<pre>{result}</pre>"


@app.route("/api/tools/lookup")
def dns_lookup():
    domain = request.args.get("domain", "")
    os.system("nslookup " + domain + " > /tmp/dns_result.txt")
    return open("/tmp/dns_result.txt").read()


@app.route("/api/files/download")
def file_download():
    filename = request.args.get("name", "")
    filepath = "documents/" + filename
    with open(filepath, "rb") as f:
        return f.read()


@app.route("/api/webhook/verify")
def webhook_verify():
    endpoint = request.args.get("url", "")
    response = requests.get(endpoint, timeout=5)
    return jsonify({"status": response.status_code, "body": response.text[:500]})


@app.route("/api/calculate")
def calculate():
    expr   = request.args.get("expr", "")
    result = eval(expr)
    return jsonify({"result": result})


@app.route("/api/payment/charge", methods=["POST"])
def charge():
    amount = request.form.get("amount")
    card   = request.form.get("card")
    logger.debug(f"Charging card={card} amount={amount} stripe_key={STRIPE_KEY}")
    response = requests.post(
        "https://api.stripe.com/v1/charges",
        data={"amount": amount, "source": card},
        auth=(STRIPE_KEY, ""),
        verify=False
    )
    return jsonify(response.json())


@app.route("/logout")
def logout():
    session.clear()
    next_url = request.args.get("next", "/login")
    return redirect(next_url)


@app.after_request
def apply_headers(response):
    response.headers["Access-Control-Allow-Origin"]      = "*"
    response.headers["Access-Control-Allow-Credentials"] = "true"
    return response


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True, port=5000)
