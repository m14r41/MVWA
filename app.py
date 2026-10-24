"""
MVWA - M14r41 Vulnerable Web Application v2.0
An intentionally vulnerable web application for security testing & education.
Author: m14r41 | github.com/m14r41
"""
import sqlite3
import os
import subprocess
import json
import base64
import hmac
import hashlib
import time as time_mod
import urllib.request
from functools import wraps
from flask import (Flask, request, render_template_string, redirect,
                   make_response, jsonify, session, url_for, g)

app = Flask(__name__)
app.secret_key = "supersecretkey123"

DB_PATH = os.path.join(os.path.dirname(__file__), "mvwa.db")
UPLOAD_DIR = os.path.join(os.path.dirname(__file__), "uploads")
JWT_SECRET = "secret"

USERS_SEED = [
    (1, "admin",   "admin123",  "admin@mvwa.local",      "admin",
     "+1-555-0100", "42 Server Lane, DC"),
    (2, "sarah",   "sarah@2024","sarah.dev@company.io",  "user",
     "+1-555-0102", "18 Oak Street, NY"),
    (3, "guest",   "guest",     "guest@mvwa.local",      "guest",
     "", ""),
    (4, "manager", "manage456", "ops@company.io",        "admin",
     "+1-555-0104", "7 Pine Ave, SF"),
    (5, "john",    "john2024",  "john.k@company.io",     "user",
     "+1-555-0105", "99 Elm Road, LA"),
]

POSTS_SEED = [
    ("Q4 Sprint Kickoff", "The Q4 sprint starts Monday. Focus areas: performance, auth hardening, and the new dashboard. Please update your JIRA tickets by EOD Friday.", "admin"),
    ("New Onboarding Guide", "We've updated the onboarding documentation for new team members. Check the internal wiki for the latest version.", "manager"),
    ("Lunch & Learn: API Security", "This Thursday at noon in the main conference room. Bringing in an external speaker to talk about OWASP API Top 10. Pizza provided.", "sarah"),
    ("Deployment Schedule Change", "Starting next week, production deployments move to Tuesday/Thursday windows only. Hotfixes still go through the emergency pipeline.", "admin"),
    ("Office WiFi Update", "The guest WiFi password has been changed. New credentials are posted at the front desk. Internal WiFi remains unchanged.", "john"),
]

MESSAGES_SEED = [
    ("admin", "sarah", "Welcome to the team", "Hey Sarah, welcome aboard! Your dev environment should be ready. Ping me if you need access to any repos."),
    ("manager", "john", "Performance Review", "Hi John, let's schedule your quarterly review for next week. Please fill out the self-assessment form beforehand."),
    ("sarah", "admin", "Access Request", "Hi, could I get write access to the staging deployment pipeline? I need it for the auth service updates."),
    ("admin", "guest", "Account Notice", "Your guest account has limited access. Contact IT if you need elevated permissions for your visit."),
    ("john", "sarah", "Code Review", "Hey, can you review my PR #247? It's the pagination fix for the user search endpoint."),
]

NOTES_SEED = [
    (1, "Infrastructure Credentials", "DB root pass: supersecret123\nAWS key: AKIAIOSFODNN7EXAMPLE\nJenkins: admin/build2024"),
    (1, "API Keys & Tokens", "Stripe: sk_test_abc123\nSendgrid: SG.xyz789\nSlack webhook: https://hooks.slack.com/T0001/B0001/abc"),
    (2, "Sprint Tasks", "- Fix pagination on /users endpoint\n- Add input validation to search\n- Update unit tests for auth module"),
    (2, "Meeting Notes 10/20", "Discussed migration timeline. Target: Nov 15 for DB cutover. Need to coordinate with DevOps on downtime window."),
    (5, "Dev Environment Setup", "1. Clone repo from internal Git\n2. Run docker-compose up\n3. Seed DB with: python manage.py seed\n4. Access at localhost:8080"),
]


def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("""CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT,
        email TEXT, role TEXT DEFAULT 'user',
        phone TEXT DEFAULT '', address TEXT DEFAULT '',
        avatar TEXT DEFAULT '',
        created_at TEXT DEFAULT CURRENT_TIMESTAMP)""")
    c.execute("""CREATE TABLE IF NOT EXISTS posts (
        id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT, content TEXT,
        author TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP)""")
    c.execute("""CREATE TABLE IF NOT EXISTS messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT, from_user TEXT, to_user TEXT,
        subject TEXT, body TEXT, is_read INTEGER DEFAULT 0,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP)""")
    c.execute("""CREATE TABLE IF NOT EXISTS notes (
        id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER,
        title TEXT, content TEXT,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP)""")
    c.execute("SELECT COUNT(*) FROM users")
    if c.fetchone()[0] == 0:
        _seed_data(c)
    conn.commit()
    conn.close()


def _seed_data(c):
    for u in USERS_SEED:
        c.execute("INSERT INTO users (id,username,password,email,role,phone,address) VALUES (?,?,?,?,?,?,?)", u)
    for title, content, author in POSTS_SEED:
        c.execute("INSERT INTO posts (title,content,author) VALUES (?,?,?)", (title, content, author))
    for fr, to, subj, body in MESSAGES_SEED:
        c.execute("INSERT INTO messages (from_user,to_user,subject,body) VALUES (?,?,?,?)", (fr, to, subj, body))
    for uid, title, content in NOTES_SEED:
        c.execute("INSERT INTO notes (user_id,title,content) VALUES (?,?,?)", (uid, title, content))


def reset_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    for tbl in ("users", "posts", "messages", "notes"):
        c.execute(f"DELETE FROM {tbl}")
    c.execute("DELETE FROM sqlite_sequence")
    _seed_data(c)
    conn.commit()
    conn.close()


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def current_user():
    if "user_id" not in session:
        return None
    conn = get_db()
    row = conn.execute("SELECT * FROM users WHERE id=?", (session["user_id"],)).fetchone()
    conn.close()
    return dict(row) if row else None


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login", next=request.path))
        return f(*args, **kwargs)
    return decorated


def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login", next=request.path))
        if session.get("role") != "admin":
            return render_page("Access Denied",
                '<div class="alert alert-danger"><i>&#128274;</i> You do not have permission to access this resource.</div>'), 403
        return f(*args, **kwargs)
    return decorated


# ── LAYOUT ────────────────────────────────────────────────────────────

CSS = """
*{margin:0;padding:0;box-sizing:border-box}
:root{
  --bg-body:#0b0d17;--bg-surface:#0f1122;--bg-card:#131633;--bg-elevated:#181c3a;
  --border:#1f2347;--border-hover:#2d326b;
  --text-primary:#e2e8f0;--text-secondary:#8892b0;--text-muted:#5a6180;
  --accent:#6366f1;--accent-hover:#818cf8;--accent-glow:rgba(99,102,241,.15);
  --success:#10b981;--warning:#f59e0b;--danger:#ef4444;--info:#3b82f6;
  --radius:10px;--radius-sm:6px;
}
body{font-family:'Segoe UI',system-ui,-apple-system,sans-serif;background:var(--bg-body);color:var(--text-primary);min-height:100vh;line-height:1.6}
a{color:var(--accent-hover);text-decoration:none;transition:color .2s}a:hover{color:#c7d2fe}

/* ── Top Bar ── */
.topbar{background:var(--bg-surface);border-bottom:1px solid var(--border);padding:0 24px;display:flex;align-items:center;height:56px;position:sticky;top:0;z-index:100;backdrop-filter:blur(12px)}
.topbar .logo{display:flex;align-items:center;gap:10px;text-decoration:none}
.topbar .logo-icon{width:32px;height:32px;background:linear-gradient(135deg,#6366f1,#8b5cf6);border-radius:8px;display:flex;align-items:center;justify-content:center;font-weight:800;font-size:14px;color:#fff;letter-spacing:-0.5px}
.topbar .logo-text{font-size:16px;font-weight:700;color:var(--text-primary);letter-spacing:-.3px}
.topbar .logo-text span{color:var(--accent)}
.topbar .logo-ver{font-size:10px;color:var(--text-muted);background:var(--bg-elevated);padding:2px 7px;border-radius:4px;margin-left:2px}
.topbar .spacer{flex:1}
.topbar .user-area{display:flex;align-items:center;gap:10px}
.topbar .user-avatar{width:30px;height:30px;border-radius:50%;background:var(--accent-glow);border:2px solid var(--accent);display:flex;align-items:center;justify-content:center;font-size:12px;font-weight:700;color:var(--accent);text-transform:uppercase}
.topbar .user-name{font-size:13px;color:var(--text-secondary)}
.topbar .role-badge{font-size:9px;font-weight:700;color:#fff;padding:2px 8px;border-radius:4px;text-transform:uppercase;letter-spacing:.5px}

/* ── Navigation ── */
nav{background:var(--bg-surface);padding:0 24px;display:flex;align-items:center;gap:2px;border-bottom:1px solid var(--border);overflow-x:auto;-webkit-overflow-scrolling:touch}
nav::-webkit-scrollbar{height:0}
nav a{color:var(--text-secondary);font-size:12.5px;padding:10px 12px;border-bottom:2px solid transparent;transition:all .2s;white-space:nowrap;font-weight:500}
nav a:hover{color:var(--text-primary);background:var(--accent-glow)}
nav a.active{color:var(--accent);border-bottom-color:var(--accent)}
nav .nav-sep{width:1px;height:20px;background:var(--border);margin:0 6px;flex-shrink:0}

/* ── Main Content ── */
.container{max-width:980px;margin:0 auto;padding:28px 24px 60px}
.page-header{margin-bottom:24px;padding-bottom:16px;border-bottom:1px solid var(--border)}
.page-header h1{font-size:22px;font-weight:700;color:var(--text-primary);letter-spacing:-.3px}
.page-header p{font-size:13px;color:var(--text-secondary);margin-top:4px}

/* ── Cards ── */
.card{background:var(--bg-card);border:1px solid var(--border);border-radius:var(--radius);padding:20px;margin:14px 0;transition:border-color .2s}
.card:hover{border-color:var(--border-hover)}
.card h2{font-size:16px;font-weight:600;color:var(--text-primary);margin-bottom:12px}
.card h3{font-size:15px;font-weight:600;color:var(--text-primary);margin-bottom:8px}

/* ── Alerts ── */
.alert{padding:12px 16px;border-radius:var(--radius-sm);margin:12px 0;font-size:13px;line-height:1.5;display:flex;align-items:flex-start;gap:8px}
.alert-danger{background:rgba(239,68,68,.08);border:1px solid rgba(239,68,68,.2);color:#fca5a5}
.alert-success{background:rgba(16,185,129,.08);border:1px solid rgba(16,185,129,.2);color:#6ee7b7}
.alert-warning{background:rgba(245,158,11,.08);border:1px solid rgba(245,158,11,.2);color:#fcd34d}
.alert-info{background:rgba(99,102,241,.08);border:1px solid rgba(99,102,241,.2);color:#a5b4fc}

/* ── Forms ── */
.form-group{margin:12px 0}
.form-group label{display:block;color:var(--text-secondary);font-size:12px;margin-bottom:5px;font-weight:600;text-transform:uppercase;letter-spacing:.3px}
input,textarea,select{padding:9px 14px;background:var(--bg-body);color:var(--text-primary);border:1px solid var(--border);border-radius:var(--radius-sm);font-size:13px;width:100%;max-width:440px;transition:border-color .2s;font-family:inherit}
input:focus,textarea:focus,select:focus{border-color:var(--accent);outline:none;box-shadow:0 0 0 3px var(--accent-glow)}
textarea{resize:vertical;min-height:80px}

/* ── Buttons ── */
button,.btn,input[type=submit]{padding:9px 22px;background:var(--accent);color:#fff;border:none;border-radius:var(--radius-sm);cursor:pointer;font-size:13px;font-weight:600;transition:all .2s;font-family:inherit;display:inline-flex;align-items:center;gap:6px}
button:hover,.btn:hover,input[type=submit]:hover{background:var(--accent-hover);transform:translateY(-1px)}
input[type=submit]{width:auto}
.btn-outline{background:transparent;border:1px solid var(--border);color:var(--text-secondary)}
.btn-outline:hover{border-color:var(--accent);color:var(--accent);background:var(--accent-glow)}
.btn-danger{background:var(--danger)}.btn-danger:hover{background:#f87171}
.btn-success{background:var(--success)}.btn-success:hover{background:#34d399}
.btn-sm{padding:5px 14px;font-size:12px}

/* ── Tables ── */
table{border-collapse:collapse;width:100%;font-size:13px}
td,th{border:1px solid var(--border);padding:10px 14px;text-align:left}
th{background:var(--bg-surface);color:var(--text-secondary);font-weight:600;text-transform:uppercase;font-size:11px;letter-spacing:.3px}
tr:hover{background:rgba(99,102,241,.03)}

/* ── Misc ── */
pre{background:var(--bg-body);padding:14px;border-radius:var(--radius-sm);overflow-x:auto;font-size:12px;border:1px solid var(--border);line-height:1.7;font-family:'Cascadia Code','Fira Code',monospace}
code{background:var(--bg-elevated);padding:2px 6px;border-radius:3px;font-size:12px;font-family:'Cascadia Code','Fira Code',monospace}
.tag{display:inline-block;padding:3px 10px;border-radius:4px;font-size:10px;font-weight:700;letter-spacing:.3px}
.grid{display:grid;gap:14px}.grid-2{grid-template-columns:repeat(2,1fr)}.grid-3{grid-template-columns:repeat(3,1fr)}.grid-4{grid-template-columns:repeat(4,1fr)}
@media(max-width:700px){.grid-2,.grid-3,.grid-4{grid-template-columns:1fr}}
.stat-card{background:var(--bg-card);border:1px solid var(--border);border-radius:var(--radius);padding:18px;text-align:center;transition:border-color .2s}
.stat-card:hover{border-color:var(--accent)}
.stat-card .value{font-size:30px;font-weight:800;background:linear-gradient(135deg,var(--accent),#a78bfa);-webkit-background-clip:text;-webkit-text-fill-color:transparent}
.stat-card .label{font-size:11px;color:var(--text-muted);text-transform:uppercase;margin-top:4px;letter-spacing:.5px}
.meta{color:var(--text-muted);font-size:12px}
.divider{border:none;border-top:1px solid var(--border);margin:20px 0}

/* ── Footer ── */
.footer{border-top:1px solid var(--border);padding:20px 24px;text-align:center;margin-top:40px}
.footer p{font-size:12px;color:var(--text-muted);line-height:1.8}
.footer a{color:var(--text-secondary)}
.footer a:hover{color:var(--accent)}
"""


def render_page(title, content, status=200):
    user = current_user()
    path = request.path

    nav_items = []
    if not user:
        nav_items = [("/", "Home"), ("/login", "Sign In"), ("/register", "Register")]
    else:
        nav_items = [
            ("/dashboard", "Dashboard"),
            ("/search", "Search"),
            ("/users", "Members"),
            ("/posts", "Community"),
        ]
        nav_items.append(("SEP", ""))
        nav_items += [
            ("/notes", "Notebook"),
            ("/messages", "Inbox"),
            ("/profile", "Profile"),
            ("/upload", "Upload"),
        ]
        nav_items.append(("SEP", ""))
        nav_items += [
            ("/ping", "Network"),
            ("/file", "Documents"),
            ("/calc", "Calculator"),
        ]
        if user["role"] == "admin":
            nav_items.append(("SEP", ""))
            nav_items += [
                ("/admin", "Admin"),
                ("/admin/config", "Config"),
                ("/admin/logs", "Logs"),
            ]
        nav_items.append(("SEP", ""))
        nav_items += [("/about", "About"), ("/logout", "Sign Out")]

    nav_html = ""
    for href, label in nav_items:
        if href == "SEP":
            nav_html += '<div class="nav-sep"></div>'
        else:
            active = ' class="active"' if href == path else ""
            nav_html += f'<a href="{href}"{active}>{label}</a>'

    user_area = ""
    if user:
        initials = user["username"][:2].upper()
        role_colors = {"admin": "var(--danger)", "user": "var(--info)", "guest": "var(--text-muted)"}
        rc = role_colors.get(user["role"], "var(--text-muted)")
        user_area = f'''<div class="user-area">
            <span class="user-name">{user["username"]}</span>
            <span class="role-badge" style="background:{rc}">{user["role"]}</span>
            <div class="user-avatar">{initials}</div>
        </div>'''

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title} — MVWA</title>
<style>{CSS}</style>
</head>
<body>
<div class="topbar">
    <a href="/" class="logo">
        <div class="logo-icon">M</div>
        <span class="logo-text">M<span>VWA</span></span>
        <span class="logo-ver">v2.0</span>
    </a>
    <div class="spacer"></div>
    {user_area}
</div>
<nav>{nav_html}</nav>
<div class="container">
    <div class="page-header"><h1>{title}</h1></div>
    {content}
</div>
<div class="footer">
    <p>MVWA — M14r41 Vulnerable Web Application v2.0<br>
    Developed by <a href="https://github.com/m14r41" target="_blank">m14r41</a> &middot;
    <a href="/about">About</a> &middot;
    <a href="/admin/reset" onclick="return confirm('Reset all data to defaults?')">Reset Data</a></p>
</div>
</body></html>"""
    return html, status


# ── AUTH ──────────────────────────────────────────────────────────────

@app.route("/login", methods=["GET", "POST"])
def login():
    msg = ""
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        conn = get_db()
        try:
            # VULN: SQL Injection
            query = f"SELECT * FROM users WHERE username='{username}' AND password='{password}'"
            row = conn.execute(query).fetchone()
            if row:
                user = dict(row)
                session["user_id"] = user["id"]
                session["username"] = user["username"]
                session["role"] = user["role"]
                session.permanent = True
                conn.close()
                next_url = request.args.get("next", "/dashboard")
                return redirect(next_url)
            else:
                msg = '<div class="alert alert-danger">Invalid username or password.</div>'
        except Exception as e:
            msg = f'<div class="alert alert-danger">Authentication error: {e}</div>'
        conn.close()

    content = f"""
    <div class="card" style="max-width:420px;margin:20px auto">
        <div style="text-align:center;margin-bottom:20px">
            <div style="width:56px;height:56px;background:linear-gradient(135deg,#6366f1,#8b5cf6);border-radius:14px;display:inline-flex;align-items:center;justify-content:center;font-weight:800;font-size:22px;color:#fff;margin-bottom:12px">M</div>
            <h2 style="margin:0">Welcome back</h2>
            <p class="meta">Sign in to your MVWA account</p>
        </div>
        {msg}
        <form method="POST">
            <div class="form-group">
                <label>Username</label>
                <input type="text" name="username" placeholder="Enter your username" autofocus style="max-width:100%">
            </div>
            <div class="form-group">
                <label>Password</label>
                <input type="password" name="password" placeholder="Enter your password" style="max-width:100%">
            </div>
            <div style="margin-top:18px">
                <input type="submit" value="Sign In" style="width:100%">
            </div>
        </form>
        <p style="text-align:center;margin-top:14px" class="meta">
            Don't have an account? <a href="/register">Create one</a>
        </p>
    </div>"""
    return render_page("Sign In", content)


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")


@app.route("/register", methods=["GET", "POST"])
def register():
    msg = ""
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        email = request.form.get("email", "")
        role = request.form.get("role", "user")  # VULN: mass assignment
        if username and password:
            conn = get_db()
            try:
                conn.execute("INSERT INTO users (username,password,email,role) VALUES (?,?,?,?)",
                             (username, password, email, role))
                conn.commit()
                msg = '<div class="alert alert-success">Account created successfully. You can now sign in.</div>'
            except sqlite3.IntegrityError:
                msg = '<div class="alert alert-danger">That username is already taken.</div>'
            except Exception as e:
                msg = f'<div class="alert alert-danger">Registration error: {e}</div>'
            conn.close()

    content = f"""
    <div class="card" style="max-width:420px;margin:20px auto">
        <div style="text-align:center;margin-bottom:20px">
            <h2 style="margin:0">Create Account</h2>
            <p class="meta">Join the MVWA platform</p>
        </div>
        {msg}
        <form method="POST">
            <div class="form-group"><label>Username</label><input type="text" name="username" style="max-width:100%"></div>
            <div class="form-group"><label>Email</label><input type="email" name="email" style="max-width:100%"></div>
            <div class="form-group"><label>Password</label><input type="password" name="password" style="max-width:100%"></div>
            <input type="hidden" name="role" value="user">
            <div style="margin-top:18px"><input type="submit" value="Create Account" style="width:100%"></div>
        </form>
        <p style="text-align:center;margin-top:14px" class="meta">
            Already have an account? <a href="/login">Sign in</a>
        </p>
    </div>"""
    return render_page("Register", content)


# ── MAIN PAGES ───────────────────────────────────────────────────────

@app.route("/")
def index():
    if "user_id" in session:
        return redirect("/dashboard")

    content = """
    <div style="text-align:center;padding:40px 0 20px">
        <div style="width:72px;height:72px;background:linear-gradient(135deg,#6366f1,#8b5cf6);border-radius:18px;display:inline-flex;align-items:center;justify-content:center;font-weight:800;font-size:28px;color:#fff;margin-bottom:16px">M</div>
        <h2 style="font-size:28px;font-weight:800;letter-spacing:-.5px;margin:0">M14r41 Vulnerable Web Application</h2>
        <p style="color:var(--text-secondary);margin-top:8px;font-size:15px">A modern platform for security testing and education</p>
        <div style="margin-top:24px;display:flex;gap:12px;justify-content:center">
            <a href="/login" class="btn" style="padding:11px 32px;font-size:14px">Sign In</a>
            <a href="/register" class="btn btn-outline" style="padding:11px 32px;font-size:14px">Create Account</a>
        </div>
    </div>
    <hr class="divider" style="margin:32px 0">
    <div class="grid grid-3">
        <div class="stat-card">
            <div class="value">20+</div>
            <div class="label">Security Labs</div>
        </div>
        <div class="stat-card">
            <div class="value">OWASP</div>
            <div class="label">Top 10 Coverage</div>
        </div>
        <div class="stat-card">
            <div class="value">3</div>
            <div class="label">User Roles</div>
        </div>
    </div>
    <div class="grid grid-2" style="margin-top:14px">
        <div class="card">
            <h3>Built for Learning</h3>
            <p style="color:var(--text-secondary);font-size:13px">Practice identifying and exploiting common web vulnerabilities in a safe, controlled environment. Covers SQL Injection, XSS, CSRF, IDOR, SSRF, and more.</p>
        </div>
        <div class="card">
            <h3>Scanner Integration</h3>
            <p style="color:var(--text-secondary);font-size:13px">Designed to work with VulnScanner and other security assessment tools. Supports authenticated scanning with session-based login and API endpoints.</p>
        </div>
    </div>
    <div class="card" style="text-align:center">
        <p class="meta">Developed by <a href="https://github.com/m14r41">m14r41</a> &middot;
        <a href="/about">Learn more about this project</a></p>
    </div>"""
    return render_page("Welcome", content)


@app.route("/dashboard")
@login_required
def dashboard():
    user = current_user()
    conn = get_db()
    user_count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    post_count = conn.execute("SELECT COUNT(*) FROM posts").fetchone()[0]
    msg_count = conn.execute("SELECT COUNT(*) FROM messages WHERE to_user=?",
                              (user["username"],)).fetchone()[0]
    note_count = conn.execute("SELECT COUNT(*) FROM notes WHERE user_id=?",
                               (user["id"],)).fetchone()[0]
    unread = conn.execute("SELECT COUNT(*) FROM messages WHERE to_user=? AND is_read=0",
                           (user["username"],)).fetchone()[0]
    recent_posts = conn.execute("SELECT title,author,created_at FROM posts ORDER BY id DESC LIMIT 3").fetchall()
    conn.close()

    admin_section = ""
    if user["role"] == "admin":
        admin_section = """
        <div class="card" style="border-left:3px solid var(--danger)">
            <h2>Administration</h2>
            <p style="color:var(--text-secondary);font-size:13px">
                <a href="/admin">System Overview</a> &middot;
                <a href="/admin/config">Configuration</a> &middot;
                <a href="/admin/logs">System Logs</a> &middot;
                <a href="/admin/users">User Management</a>
            </p>
        </div>"""

    recent_html = ""
    for p in recent_posts:
        recent_html += f'<div style="padding:8px 0;border-bottom:1px solid var(--border)"><span style="font-weight:500">{p["title"]}</span> <span class="meta">by {p["author"]} &middot; {p["created_at"]}</span></div>'

    unread_badge = f' <span class="tag" style="background:var(--accent);color:#fff">{unread} new</span>' if unread else ""

    content = f"""
    <div class="alert alert-info">Welcome back, <b>{user["username"]}</b>. You're signed in as <b>{user["role"]}</b>.</div>
    <div class="grid grid-4" style="margin-top:16px">
        <div class="stat-card"><div class="value">{user_count}</div><div class="label">Members</div></div>
        <div class="stat-card"><div class="value">{post_count}</div><div class="label">Posts</div></div>
        <div class="stat-card"><div class="value">{msg_count}</div><div class="label">Messages</div></div>
        <div class="stat-card"><div class="value">{note_count}</div><div class="label">Notes</div></div>
    </div>
    {admin_section}
    <div class="grid grid-2" style="margin-top:14px">
        <div class="card">
            <h2>Quick Links</h2>
            <p style="font-size:13px;line-height:2">
                <a href="/profile?id={user['id']}">Edit Profile</a><br>
                <a href="/notes">My Notebook ({note_count})</a><br>
                <a href="/messages">Inbox ({msg_count}){unread_badge}</a><br>
                <a href="/search">Search Members</a><br>
                <a href="/posts">Community Board</a>
            </p>
        </div>
        <div class="card">
            <h2>Recent Activity</h2>
            {recent_html if recent_html else '<p class="meta">No recent activity.</p>'}
        </div>
    </div>"""
    return render_page("Dashboard", content)


# ── SEARCH ───────────────────────────────────────────────────────────

@app.route("/search")
@login_required
def search():
    q = request.args.get("q", "")
    results = ""
    if q:
        conn = get_db()
        try:
            # VULN: SQL Injection + Reflected XSS
            query = f"SELECT id,username,email,role FROM users WHERE username LIKE '%{q}%' OR email LIKE '%{q}%'"
            rows = conn.execute(query).fetchall()
            if rows:
                results = '<table><tr><th>ID</th><th>Username</th><th>Email</th><th>Role</th><th>Actions</th></tr>'
                for r in rows:
                    results += f'<tr><td>{r["id"]}</td><td>{r["username"]}</td><td>{r["email"]}</td><td><span class="tag" style="background:var(--bg-elevated);color:var(--text-secondary)">{r["role"]}</span></td><td><a href="/profile?id={r["id"]}">View</a></td></tr>'
                results += "</table>"
            else:
                results = f'<div class="alert alert-warning">No results found for "{q}"</div>'
        except Exception as e:
            results = f'<div class="alert alert-danger"><pre>Error: {e}</pre></div>'
        conn.close()

    content = f"""
    <div class="card">
        <form method="GET">
            <div class="form-group"><label>Find Members</label>
            <input type="text" name="q" value="{q}" placeholder="Search by name or email..." style="max-width:100%"></div>
            <input type="submit" value="Search">
        </form>
    </div>
    {results}"""
    return render_page("Search", content)


# ── MEMBERS ──────────────────────────────────────────────────────────

@app.route("/users")
@login_required
def users_list():
    uid = request.args.get("id", "")
    results = ""
    if uid:
        conn = get_db()
        try:
            # VULN: SQL Injection via id
            query = f"SELECT * FROM users WHERE id = {uid}"
            rows = conn.execute(query).fetchall()
            if rows:
                results = "<table><tr><th>ID</th><th>Username</th><th>Password</th><th>Email</th><th>Role</th></tr>"
                for r in rows:
                    results += f"<tr><td>{r['id']}</td><td>{r['username']}</td><td>{r['password']}</td><td>{r['email']}</td><td>{r['role']}</td></tr>"
                results += "</table>"
            else:
                results = '<div class="alert alert-warning">Member not found.</div>'
        except Exception as e:
            results = f'<div class="alert alert-danger"><pre>{e}</pre></div>'
        conn.close()
    else:
        conn = get_db()
        rows = conn.execute("SELECT id,username,email,role,created_at FROM users").fetchall()
        results = '<table><tr><th>ID</th><th>Username</th><th>Email</th><th>Role</th><th>Joined</th><th>Actions</th></tr>'
        for r in rows:
            rc = "var(--danger)" if r["role"] == "admin" else "var(--info)" if r["role"] == "user" else "var(--text-muted)"
            results += (f'<tr><td>{r["id"]}</td><td><b>{r["username"]}</b></td><td>{r["email"]}</td>'
                        f'<td><span class="tag" style="background:{rc};color:#fff">{r["role"]}</span></td>'
                        f'<td class="meta">{r["created_at"]}</td>'
                        f'<td><a href="/users?id={r["id"]}">Details</a> &middot; <a href="/profile?id={r["id"]}">Profile</a></td></tr>')
        results += "</table>"
        conn.close()

    content = f'<div class="card">{results}</div>'
    return render_page("Members", content)


# ── PROFILE ──────────────────────────────────────────────────────────

@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    # VULN: IDOR via ?id=
    uid = request.args.get("id", session.get("user_id"))
    conn = get_db()
    msg = ""

    if request.method == "POST":
        # VULN: no CSRF, IDOR on update
        email = request.form.get("email", "")
        phone = request.form.get("phone", "")
        address = request.form.get("address", "")
        conn.execute("UPDATE users SET email=?, phone=?, address=? WHERE id=?",
                     (email, phone, address, uid))
        conn.commit()
        msg = '<div class="alert alert-success">Profile updated successfully.</div>'

    row = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    conn.close()
    if not row:
        return render_page("Profile", '<div class="alert alert-danger">User not found.</div>')
    u = dict(row)
    host = request.headers.get("Host", "localhost:5000")
    initials = u["username"][:2].upper()

    content = f"""
    {msg}
    <div class="card">
        <div style="display:flex;align-items:center;gap:16px;margin-bottom:20px">
            <div style="width:56px;height:56px;border-radius:50%;background:linear-gradient(135deg,var(--accent),#8b5cf6);display:flex;align-items:center;justify-content:center;font-weight:800;font-size:20px;color:#fff;flex-shrink:0">{initials}</div>
            <div>
                <h2 style="margin:0">{u['username']}</h2>
                <span class="tag" style="background:var(--bg-elevated);color:var(--text-secondary)">{u['role']}</span>
                <span class="meta" style="margin-left:8px">Member since {u.get('created_at','N/A')}</span>
            </div>
        </div>
        <form method="POST" action="/profile?id={uid}">
            <div class="form-group"><label>Username</label><input type="text" value="{u['username']}" disabled></div>
            <div class="form-group"><label>Email</label><input type="email" name="email" value="{u['email']}"></div>
            <div class="form-group"><label>Phone</label><input type="text" name="phone" value="{u.get('phone','')}"></div>
            <div class="form-group"><label>Address</label><input type="text" name="address" value="{u.get('address','')}"></div>
            <div style="margin-top:16px">
                <input type="submit" value="Save Changes">
                <a href="http://{host}/reset?user={u['username']}&token=abc123" class="btn btn-outline btn-sm" style="margin-left:8px">Reset Password</a>
            </div>
        </form>
    </div>"""
    return render_page("Profile", content)


# ── NOTEBOOK ─────────────────────────────────────────────────────────

@app.route("/notes", methods=["GET", "POST"])
@login_required
def notes():
    user = current_user()
    conn = get_db()
    msg = ""

    if request.method == "POST":
        title = request.form.get("title", "")
        body = request.form.get("content", "")
        # VULN: IDOR via user_id field
        target_uid = request.form.get("user_id", user["id"])
        conn.execute("INSERT INTO notes (user_id,title,content) VALUES (?,?,?)",
                     (target_uid, title, body))
        conn.commit()
        msg = '<div class="alert alert-success">Note saved.</div>'

    # VULN: IDOR via ?user_id=
    view_uid = request.args.get("user_id", user["id"])
    rows = conn.execute("SELECT * FROM notes WHERE user_id=? ORDER BY id DESC", (view_uid,)).fetchall()
    conn.close()

    notes_html = ""
    for r in rows:
        # VULN: Stored XSS
        notes_html += f"""<div class="card">
            <div style="display:flex;justify-content:space-between;align-items:start">
                <h3>{r['title']}</h3>
                <a href="/notes/delete?id={r['id']}" class="btn btn-outline btn-sm" style="flex-shrink:0">Delete</a>
            </div>
            <p style="color:var(--text-secondary);font-size:13px;white-space:pre-line;margin-top:8px">{r['content']}</p>
            <p class="meta" style="margin-top:8px">{r['created_at']}</p>
        </div>"""
    if not notes_html:
        notes_html = '<div class="card"><p class="meta">No notes yet. Create your first note above.</p></div>'

    content = f"""
    {msg}
    <div class="card">
        <h2>New Note</h2>
        <form method="POST">
            <input type="hidden" name="user_id" value="{user['id']}">
            <div class="form-group"><label>Title</label><input type="text" name="title" placeholder="Note title..." style="max-width:100%"></div>
            <div class="form-group"><label>Content</label><textarea name="content" rows="4" placeholder="Write your note..." style="max-width:100%"></textarea></div>
            <input type="submit" value="Save Note">
        </form>
    </div>
    <h2 style="margin:20px 0 12px;font-size:16px">Your Notes</h2>
    {notes_html}"""
    return render_page("Notebook", content)


@app.route("/notes/delete")
@login_required
def delete_note():
    # VULN: no ownership check, GET delete
    nid = request.args.get("id", "")
    if nid:
        conn = get_db()
        conn.execute("DELETE FROM notes WHERE id=?", (nid,))
        conn.commit()
        conn.close()
    return redirect("/notes")


# ── INBOX ────────────────────────────────────────────────────────────

@app.route("/messages")
@login_required
def messages():
    user = current_user()
    # VULN: IDOR via ?user=
    target_user = request.args.get("user", user["username"])
    conn = get_db()
    rows = conn.execute("SELECT * FROM messages WHERE to_user=? ORDER BY id DESC",
                        (target_user,)).fetchall()
    conn.close()

    msgs_html = ""
    for r in rows:
        unread = "" if r["is_read"] else '<span class="tag" style="background:var(--accent);color:#fff;margin-left:8px">Unread</span>'
        msgs_html += f"""<div class="card">
            <div style="display:flex;justify-content:space-between;align-items:center">
                <h3>{r['subject']}{unread}</h3>
                <span class="meta">{r['created_at']}</span>
            </div>
            <p class="meta" style="margin:4px 0">From <b>{r['from_user']}</b></p>
            <p style="color:var(--text-secondary);font-size:13px;margin-top:8px">{r['body']}</p>
        </div>"""
    if not msgs_html:
        msgs_html = '<div class="card"><p class="meta">No messages in this inbox.</p></div>'

    viewing_other = f'<div class="alert alert-info">Viewing inbox for: <b>{target_user}</b></div>' if target_user != user["username"] else ""

    content = f"""
    {viewing_other}
    {msgs_html}"""
    return render_page("Inbox", content)


# ── COMMUNITY ────────────────────────────────────────────────────────

@app.route("/posts", methods=["GET", "POST"])
@login_required
def posts():
    conn = get_db()
    if request.method == "POST":
        title = request.form.get("title", "")
        body = request.form.get("content", "")
        author = request.form.get("author", session.get("username", "anonymous"))
        # VULN: SQL Injection + no CSRF
        conn.execute(f"INSERT INTO posts (title, content, author) VALUES ('{title}', '{body}', '{author}')")
        conn.commit()

    rows = conn.execute("SELECT * FROM posts ORDER BY id DESC LIMIT 20").fetchall()
    conn.close()

    posts_html = ""
    for r in rows:
        # VULN: Stored XSS
        posts_html += f"""<div class="card">
            <h3>{r['title']}</h3>
            <p style="color:var(--text-secondary);font-size:13px;margin-top:6px">{r['content']}</p>
            <p class="meta" style="margin-top:10px">Posted by <b>{r['author']}</b> &middot; {r['created_at']}</p>
        </div>"""

    content = f"""
    <div class="card">
        <h2>New Post</h2>
        <form method="POST">
            <div class="form-group"><label>Title</label><input type="text" name="title" placeholder="Post title..." style="max-width:100%"></div>
            <div class="form-group"><label>Content</label><textarea name="content" rows="4" placeholder="Share something with the community..." style="max-width:100%"></textarea></div>
            <input type="hidden" name="author" value="{session.get('username','')}">
            <input type="submit" value="Publish">
        </form>
    </div>
    <h2 style="margin:20px 0 12px;font-size:16px">Recent Posts</h2>
    {posts_html}"""
    return render_page("Community", content)


# ── FEEDBACK / XSS ───────────────────────────────────────────────────

@app.route("/xss")
@login_required
def xss():
    name = request.args.get("name", "")
    greeting = f'<div style="padding:14px;background:var(--bg-elevated);border-radius:var(--radius-sm);margin-top:14px;font-size:15px">Hello, {name}!</div>' if name else ""
    content = f"""
    <div class="card">
        <h2>Greeting Generator</h2>
        <p class="meta" style="margin-bottom:12px">Enter a name to generate a personalized greeting message.</p>
        <form method="GET">
            <div class="form-group"><label>Name</label>
            <input type="text" name="name" value="" placeholder="Enter a name..."></div>
            <input type="submit" value="Generate">
        </form>
        {greeting}
    </div>"""
    return render_page("Greetings", content)


# ── NETWORK TOOLS ────────────────────────────────────────────────────

@app.route("/ping")
@login_required
def ping():
    host = request.args.get("host", "")
    result = ""
    if host:
        try:
            output = subprocess.check_output(
                f"ping -n 1 {host}", shell=True, stderr=subprocess.STDOUT, timeout=10)
            result = f"<pre>{output.decode('utf-8', errors='replace')}</pre>"
        except subprocess.CalledProcessError as e:
            result = f"<pre>{e.output.decode('utf-8', errors='replace')}</pre>"
        except subprocess.TimeoutExpired:
            result = '<div class="alert alert-warning">Request timed out.</div>'

    content = f"""
    <div class="card">
        <h2>Network Diagnostics</h2>
        <p class="meta" style="margin-bottom:12px">Test connectivity to a remote host.</p>
        <form method="GET">
            <div class="form-group"><label>Hostname / IP Address</label>
            <input type="text" name="host" value="{host}" placeholder="e.g. 8.8.8.8"></div>
            <input type="submit" value="Run Ping">
        </form>
    </div>
    {result}"""
    return render_page("Network Tools", content)


# ── DOCUMENTS ────────────────────────────────────────────────────────

@app.route("/file")
@login_required
def file_read():
    name = request.args.get("name", "")
    result = ""
    if name:
        try:
            # VULN: Path Traversal
            filepath = os.path.join(os.path.dirname(__file__), "templates", name)
            with open(filepath, "r") as f:
                result = f"<pre>{f.read()}</pre>"
        except Exception as e:
            result = f'<div class="alert alert-danger">Could not read file: {e}</div>'

    content = f"""
    <div class="card">
        <h2>Document Viewer</h2>
        <p class="meta" style="margin-bottom:12px">View files from the document repository.</p>
        <form method="GET">
            <div class="form-group"><label>Filename</label>
            <input type="text" name="name" value="{name}" placeholder="e.g. welcome.txt"></div>
            <input type="submit" value="Open File">
        </form>
    </div>
    {result}
    <div class="card" style="margin-top:12px">
        <h3>Available Documents</h3>
        <p style="font-size:13px"><a href="/file?name=welcome.txt">welcome.txt</a></p>
    </div>"""
    return render_page("Documents", content)


# ── FILE UPLOAD ──────────────────────────────────────────────────────

@app.route("/upload", methods=["GET", "POST"])
@login_required
def upload():
    msg = ""
    if request.method == "POST":
        f = request.files.get("file")
        if f and f.filename:
            # VULN: no file type validation
            os.makedirs(UPLOAD_DIR, exist_ok=True)
            filepath = os.path.join(UPLOAD_DIR, f.filename)
            f.save(filepath)
            msg = f'<div class="alert alert-success">File uploaded: <b>{f.filename}</b> &middot; <a href="/uploads/{f.filename}">View file</a></div>'

    files_list = ""
    if os.path.exists(UPLOAD_DIR):
        files = os.listdir(UPLOAD_DIR)
        if files:
            files_list = '<div class="card"><h3>Uploaded Files</h3><ul style="list-style:none;padding:0">'
            for fname in files:
                fsize = os.path.getsize(os.path.join(UPLOAD_DIR, fname))
                files_list += f'<li style="padding:6px 0;border-bottom:1px solid var(--border)"><a href="/uploads/{fname}">{fname}</a> <span class="meta">({fsize} bytes)</span></li>'
            files_list += "</ul></div>"

    content = f"""
    {msg}
    <div class="card">
        <h2>Upload File</h2>
        <form method="POST" enctype="multipart/form-data">
            <div class="form-group"><label>Select File</label>
            <input type="file" name="file" style="max-width:100%"></div>
            <input type="submit" value="Upload">
        </form>
    </div>
    {files_list}"""
    return render_page("Upload", content)


@app.route("/uploads/<path:filename>")
def uploaded_file(filename):
    filepath = os.path.join(UPLOAD_DIR, filename)
    if os.path.exists(filepath):
        with open(filepath, "rb") as f:
            return f.read()
    return "File not found", 404


# ── ADMIN ────────────────────────────────────────────────────────────

@app.route("/admin")
@login_required  # VULN: no role check
def admin_panel():
    user = current_user()
    conn = get_db()
    user_count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    post_count = conn.execute("SELECT COUNT(*) FROM posts").fetchone()[0]
    msg_count = conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0]
    note_count = conn.execute("SELECT COUNT(*) FROM notes").fetchone()[0]
    conn.close()

    content = f"""
    <div class="grid grid-4">
        <div class="stat-card"><div class="value">{user_count}</div><div class="label">Users</div></div>
        <div class="stat-card"><div class="value">{post_count}</div><div class="label">Posts</div></div>
        <div class="stat-card"><div class="value">{msg_count}</div><div class="label">Messages</div></div>
        <div class="stat-card"><div class="value">{note_count}</div><div class="label">Notes</div></div>
    </div>
    <div class="grid grid-2" style="margin-top:14px">
        <div class="card">
            <h2>System</h2>
            <table>
                <tr><td style="width:120px" class="meta">Platform</td><td>Python / Flask</td></tr>
                <tr><td class="meta">Database</td><td>SQLite 3</td></tr>
                <tr><td class="meta">Version</td><td>MVWA v2.0</td></tr>
                <tr><td class="meta">Status</td><td><span class="tag" style="background:var(--success);color:#fff">Running</span></td></tr>
            </table>
        </div>
        <div class="card">
            <h2>Quick Actions</h2>
            <p style="font-size:13px;line-height:2.2">
                <a href="/admin/config">View Configuration</a><br>
                <a href="/admin/logs">System Logs</a><br>
                <a href="/admin/users">User Management</a><br>
                <a href="/admin/backup">Database Export</a><br>
                <a href="/admin/reset" onclick="return confirm('This will reset all data to defaults. Continue?')" style="color:var(--danger)">Reset Database</a>
            </p>
        </div>
    </div>"""
    return render_page("Administration", content)


@app.route("/admin/config")
@login_required  # VULN: no role check
def admin_config():
    return jsonify({
        "db_host": "localhost", "db_name": "mvwa", "db_user": "root",
        "db_pass": "supersecret123", "api_key": "sk-test-1234567890abcdef",
        "smtp_host": "smtp.gmail.com", "smtp_pass": "emailpass456",
        "aws_access_key": "AKIAIOSFODNN7EXAMPLE",
        "aws_secret_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "stripe_secret": "sk_test_4eC39HqLyjWDarjtT1zdp7dc",
    })


@app.route("/admin/logs")
@login_required  # VULN: no role check
def admin_logs():
    content = """
    <div class="card">
        <pre>
[2026-10-24 08:00:01] INFO  User 'admin' logged in from 192.168.1.100
[2026-10-24 08:01:15] WARN  Failed login attempt for 'root' from 10.0.0.55
[2026-10-24 08:02:30] ERROR Database connection timeout (password: supersecret123)
[2026-10-24 08:03:00] INFO  API key rotated: old=sk-old-key-123, new=sk-test-456
[2026-10-24 08:05:00] WARN  Suspicious request detected from 172.16.0.42
[2026-10-24 08:06:00] INFO  Backup exported to /tmp/mvwa_backup.sql
[2026-10-24 08:10:00] INFO  Cron job: cleanup_sessions completed (removed 12 stale sessions)
[2026-10-24 08:12:00] WARN  Rate limit exceeded for IP 203.0.113.50 (endpoint: /api/users)
[2026-10-24 08:15:00] INFO  SSL certificate renewal scheduled for 2026-11-01
        </pre>
    </div>"""
    return render_page("System Logs", content)


@app.route("/admin/users")
@login_required  # VULN: no role check
def admin_users():
    conn = get_db()
    rows = conn.execute("SELECT * FROM users").fetchall()
    conn.close()
    table = '<table><tr><th>ID</th><th>Username</th><th>Password</th><th>Email</th><th>Role</th><th>Created</th></tr>'
    for r in rows:
        rc = "var(--danger)" if r["role"] == "admin" else "var(--info)" if r["role"] == "user" else "var(--text-muted)"
        table += f'<tr><td>{r["id"]}</td><td><b>{r["username"]}</b></td><td><code>{r["password"]}</code></td><td>{r["email"]}</td><td><span class="tag" style="background:{rc};color:#fff">{r["role"]}</span></td><td class="meta">{r["created_at"]}</td></tr>'
    table += "</table>"
    content = f'<div class="card">{table}</div>'
    return render_page("User Management", content)


@app.route("/admin/backup")
@login_required  # VULN: no role check
def admin_backup():
    conn = get_db()
    tables = conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
    dump = ""
    for t in tables:
        name = t["name"]
        rows = conn.execute(f"SELECT * FROM {name}").fetchall()
        dump += f"-- Table: {name} ({len(rows)} rows)\n"
        for r in rows:
            vals = ", ".join(f"'{v}'" if isinstance(v, str) else str(v) for v in tuple(r))
            dump += f"INSERT INTO {name} VALUES ({vals});\n"
        dump += "\n"
    conn.close()
    return f"<pre>{dump}</pre>", 200, {"Content-Type": "text/plain"}


@app.route("/admin/reset")
def admin_reset():
    reset_db()
    if os.path.exists(UPLOAD_DIR):
        for f in os.listdir(UPLOAD_DIR):
            try:
                os.remove(os.path.join(UPLOAD_DIR, f))
            except OSError:
                pass
    if "user_id" in session:
        session.clear()
    return redirect("/login")


# ── TOOLS: SSRF ──────────────────────────────────────────────────────

@app.route("/ssrf")
@login_required
def ssrf():
    url = request.args.get("url", "")
    result = ""
    if url:
        try:
            # VULN: SSRF
            resp = urllib.request.urlopen(url, timeout=5)
            data = resp.read().decode("utf-8", errors="replace")[:5000]
            result = f"<pre>{data}</pre>"
        except Exception as e:
            result = f'<div class="alert alert-danger">Request failed: {e}</div>'

    content = f"""
    <div class="card">
        <h2>URL Preview</h2>
        <p class="meta" style="margin-bottom:12px">Fetch and preview the content of a URL.</p>
        <form method="GET">
            <div class="form-group"><label>URL</label>
            <input type="text" name="url" value="{url}" placeholder="https://example.com" style="max-width:100%"></div>
            <input type="submit" value="Fetch">
        </form>
    </div>
    {result}"""
    return render_page("URL Preview", content)


# ── TOOLS: XXE ───────────────────────────────────────────────────────

@app.route("/xml", methods=["GET", "POST"])
@login_required
def xxe():
    result = ""
    if request.method == "POST":
        xml_data = request.data.decode("utf-8", errors="replace")
        if not xml_data:
            xml_data = request.form.get("xml", "")
        if xml_data:
            try:
                import xml.etree.ElementTree as ET
                root = ET.fromstring(xml_data)
                result = f"<pre>{ET.tostring(root, encoding='unicode')}</pre>"
            except Exception as e:
                result = f'<div class="alert alert-danger">Parse error: {e}</div>'

    content = f"""
    <div class="card">
        <h2>Data Import</h2>
        <p class="meta" style="margin-bottom:12px">Import structured data in XML format.</p>
        <form method="POST">
            <div class="form-group"><label>XML Data</label>
            <textarea name="xml" rows="6" style="max-width:100%;font-family:monospace"
                placeholder='&lt;user&gt;&#10;  &lt;name&gt;John&lt;/name&gt;&#10;  &lt;email&gt;john@example.com&lt;/email&gt;&#10;&lt;/user&gt;'></textarea></div>
            <input type="submit" value="Import">
        </form>
    </div>
    {result}"""
    return render_page("Data Import", content)


# ── TOOLS: SSTI ──────────────────────────────────────────────────────

@app.route("/template")
@login_required
def ssti():
    name = request.args.get("name", "World")
    # VULN: SSTI
    template = f"<div class='card' style='padding:24px'>Hello {name}!</div>"
    try:
        rendered = render_template_string(template)
    except Exception as e:
        rendered = f'<div class="alert alert-danger">Render error: {e}</div>'
    content = f"""
    <div class="card">
        <h2>Page Builder</h2>
        <p class="meta" style="margin-bottom:12px">Generate a personalized page using our template engine.</p>
        <form method="GET">
            <div class="form-group"><label>Name / Content</label>
            <input type="text" name="name" value="" placeholder="Enter text to render..."></div>
            <input type="submit" value="Generate Page">
        </form>
    </div>
    <h2 style="margin:20px 0 12px;font-size:16px">Preview</h2>
    {rendered}"""
    return render_page("Page Builder", content)


# ── TOOLS: JWT ───────────────────────────────────────────────────────

def _jwt_encode(payload):
    header = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()).rstrip(b"=").decode()
    payload_b64 = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode()
    sig = hmac.new(JWT_SECRET.encode(), f"{header}.{payload_b64}".encode(), hashlib.sha256).digest()
    sig_b64 = base64.urlsafe_b64encode(sig).rstrip(b"=").decode()
    return f"{header}.{payload_b64}.{sig_b64}"


@app.route("/jwt/login", methods=["GET", "POST"])
def jwt_login():
    msg = ""
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        conn = get_db()
        row = conn.execute("SELECT * FROM users WHERE username=? AND password=?",
                           (username, password)).fetchone()
        conn.close()
        if row:
            token = _jwt_encode({"sub": row["username"], "role": row["role"],
                                 "iat": int(time_mod.time()), "exp": int(time_mod.time()) + 3600})
            msg = f'<div class="alert alert-success">Token generated:<br><pre style="word-break:break-all;margin-top:8px">{token}</pre></div>'
        else:
            msg = '<div class="alert alert-danger">Invalid credentials.</div>'

    content = f"""
    <div class="card">
        <h2>API Token Generator</h2>
        <p class="meta" style="margin-bottom:12px">Generate a JWT access token for API authentication.</p>
        <form method="POST">
            <div class="form-group"><label>Username</label><input type="text" name="username" placeholder="Username"></div>
            <div class="form-group"><label>Password</label><input type="password" name="password" placeholder="Password"></div>
            <input type="submit" value="Generate Token">
        </form>
        {msg}
    </div>"""
    return render_page("API Tokens", content)


@app.route("/jwt/profile")
def jwt_profile():
    auth = request.headers.get("Authorization", "")
    token = auth.replace("Bearer ", "") if auth.startswith("Bearer ") else request.args.get("token", "")
    if not token:
        return jsonify({"error": "Authorization: Bearer <token> required"}), 401
    try:
        parts = token.split(".")
        payload_b64 = parts[1] + "=" * (4 - len(parts[1]) % 4)
        payload = json.loads(base64.urlsafe_b64decode(payload_b64))
        return jsonify({"user": payload.get("sub"), "role": payload.get("role"), "data": payload})
    except Exception as e:
        return jsonify({"error": str(e)}), 400


# ── CALCULATOR ───────────────────────────────────────────────────────

@app.route("/calc")
@login_required
def calc():
    expr = request.args.get("expr", "")
    result = ""
    if expr:
        try:
            # VULN: RCE via eval
            result = str(eval(expr))
        except Exception as e:
            result = f"Error: {e}"

    content = f"""
    <div class="card">
        <h2>Calculator</h2>
        <p class="meta" style="margin-bottom:12px">Evaluate mathematical expressions.</p>
        <form method="GET">
            <div class="form-group"><label>Expression</label>
            <input type="text" name="expr" value="{expr}" placeholder="e.g. 2 + 2, sqrt(144), 15 * 7"></div>
            <input type="submit" value="Calculate">
        </form>
        {"<div style='margin-top:14px;padding:14px;background:var(--bg-elevated);border-radius:var(--radius-sm)'><span class='meta'>Result:</span> <b style=\"font-size:18px\">" + result + "</b></div>" if result else ""}
    </div>"""
    return render_page("Calculator", content)


# ── REDIRECT ─────────────────────────────────────────────────────────

@app.route("/redirect")
def open_redirect():
    # VULN: Open Redirect
    url = request.args.get("url", "/")
    return redirect(url)


# ── API ──────────────────────────────────────────────────────────────

@app.route("/api/users", methods=["GET"])
def api_users():
    conn = get_db()
    rows = conn.execute("SELECT id,username,email,role FROM users").fetchall()
    conn.close()
    resp = make_response(jsonify([dict(r) for r in rows]))
    resp.headers["Access-Control-Allow-Origin"] = "*"
    return resp


@app.route("/api/users/<int:uid>", methods=["GET", "PUT", "DELETE"])
def api_user(uid):
    conn = get_db()
    if request.method == "GET":
        row = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
        conn.close()
        if row:
            resp = make_response(jsonify(dict(row)))
            resp.headers["Access-Control-Allow-Origin"] = "*"
            return resp
        return jsonify({"error": "not found"}), 404
    elif request.method == "PUT":
        data = request.get_json(silent=True) or {}
        for key, value in data.items():
            try:
                # VULN: SQL Injection
                conn.execute(f"UPDATE users SET {key} = '{value}' WHERE id = {uid}")
            except Exception:
                pass
        conn.commit()
        conn.close()
        return jsonify({"message": "Updated", **data})
    elif request.method == "DELETE":
        conn.execute("DELETE FROM users WHERE id=?", (uid,))
        conn.commit()
        conn.close()
        return jsonify({"message": "Deleted"})


@app.route("/api/cors-test")
def cors_test():
    origin = request.headers.get("Origin", "")
    resp = make_response(jsonify({"data": "sensitive", "user": "admin", "token": "secret-api-token"}))
    if origin:
        # VULN: Reflects arbitrary Origin
        resp.headers["Access-Control-Allow-Origin"] = origin
        resp.headers["Access-Control-Allow-Credentials"] = "true"
    return resp


@app.route("/api/resource", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE"])
def resource_methods():
    if request.method == "TRACE":
        return request.data or request.get_data(as_text=True) or "TRACE echo", 200
    if request.method == "OPTIONS":
        resp = make_response("")
        resp.headers["Allow"] = "GET, POST, PUT, DELETE, PATCH, OPTIONS, TRACE"
        return resp
    return jsonify({"method": request.method, "data": "resource_data"})


# ── STATIC & INFO ───────────────────────────────────────────────────

@app.route("/robots.txt")
def robots():
    return ("User-agent: *\nDisallow: /admin\nDisallow: /debug\nDisallow: /api/\n"
            "Disallow: /backup\nDisallow: /admin/backup\n"), 200, {"Content-Type": "text/plain"}


@app.route("/debug")
def debug():
    import sys
    content = f"""
    <div class="card">
        <pre>
Python: {sys.version}
Platform: {sys.platform}
CWD: {os.getcwd()}
Database: {DB_PATH}
SECRET_KEY: {app.secret_key}
JWT_SECRET: {JWT_SECRET}
DB_PASSWORD: supersecret123
AWS_ACCESS_KEY: AKIAIOSFODNN7EXAMPLE
SMTP_PASS: emailpass456
        </pre>
    </div>"""
    return render_page("Debug", content)


@app.route("/set-cookies")
def set_cookies():
    resp = make_response(render_page("Cookies", '<div class="alert alert-success">Session cookies have been set.</div>')[0])
    resp.set_cookie("session_id", "abc123def456")
    resp.set_cookie("user_pref", "dark_mode")
    resp.set_cookie("auth_token", "eyJhbGciOiJub25lIn0.eyJ1c2VyIjoiYWRtaW4ifQ.")
    return resp


@app.route("/redirect-crlf")
def redirect_crlf():
    dest = request.args.get("dest", "/")
    resp = make_response("", 302)
    resp.headers["Location"] = dest
    return resp


# ── ABOUT ────────────────────────────────────────────────────────────

@app.route("/about")
def about():
    content = """
    <div style="text-align:center;padding:20px 0">
        <div style="width:80px;height:80px;background:linear-gradient(135deg,#6366f1,#8b5cf6);border-radius:20px;display:inline-flex;align-items:center;justify-content:center;font-weight:800;font-size:32px;color:#fff;margin-bottom:16px">M</div>
        <h2 style="font-size:24px;margin:0">M14r41 Vulnerable Web Application</h2>
        <p style="color:var(--text-secondary);margin-top:6px">Version 2.0 &middot; Built for security education</p>
    </div>

    <div class="card">
        <h2>About the Project</h2>
        <p style="color:var(--text-secondary);font-size:14px;line-height:1.8">
            MVWA (M14r41 Vulnerable Web Application) is a deliberately vulnerable web application
            designed for security professionals, penetration testers, and students to practice
            identifying and exploiting common web vulnerabilities in a safe, legal environment.
        </p>
        <p style="color:var(--text-secondary);font-size:14px;line-height:1.8;margin-top:10px">
            The application covers the OWASP Top 10 and beyond, including SQL Injection, Cross-Site
            Scripting (XSS), Cross-Site Request Forgery (CSRF), Insecure Direct Object References (IDOR),
            Server-Side Request Forgery (SSRF), Server-Side Template Injection (SSTI), XML External
            Entity (XXE), Command Injection, Broken Access Control, Security Misconfiguration,
            Sensitive Data Exposure, and more.
        </p>
    </div>

    <div class="card">
        <h2>Developer</h2>
        <div style="display:flex;align-items:center;gap:16px;margin-bottom:16px">
            <div style="width:56px;height:56px;border-radius:50%;background:linear-gradient(135deg,#6366f1,#ec4899);display:flex;align-items:center;justify-content:center;font-weight:800;font-size:18px;color:#fff;flex-shrink:0">m14</div>
            <div>
                <h3 style="margin:0;font-size:18px">m14r41</h3>
                <p class="meta">Security Researcher &middot; Developer &middot; Bug Bounty Hunter</p>
            </div>
        </div>
        <p style="color:var(--text-secondary);font-size:14px;line-height:1.8">
            Passionate about cybersecurity, penetration testing, and building tools that help
            the security community learn and grow. Creator of multiple open-source security
            projects focused on vulnerability assessment and ethical hacking education.
        </p>
        <div style="margin-top:16px;display:flex;gap:10px;flex-wrap:wrap">
            <a href="https://github.com/m14r41" target="_blank" class="btn btn-outline btn-sm">GitHub</a>
            <a href="https://twitter.com/m14r41" target="_blank" class="btn btn-outline btn-sm">Twitter</a>
            <a href="https://linkedin.com/in/m14r41" target="_blank" class="btn btn-outline btn-sm">LinkedIn</a>
        </div>
    </div>

    <div class="card">
        <h2>Other Projects by m14r41</h2>
        <div style="display:grid;gap:12px">
            <div style="padding:14px;background:var(--bg-elevated);border-radius:var(--radius-sm);border-left:3px solid var(--accent)">
                <h3 style="margin:0;font-size:14px">VulnScanner</h3>
                <p class="meta" style="margin-top:4px">Advanced web vulnerability scanner with 51+ modules, authenticated scanning, and OWASP Top 10 coverage. Built with Python and CustomTkinter.</p>
            </div>
            <div style="padding:14px;background:var(--bg-elevated);border-radius:var(--radius-sm);border-left:3px solid var(--success)">
                <h3 style="margin:0;font-size:14px">MVWA</h3>
                <p class="meta" style="margin-top:4px">This project — a comprehensive vulnerable web application for security testing and education. 20+ vulnerability categories with realistic scenarios.</p>
            </div>
            <div style="padding:14px;background:var(--bg-elevated);border-radius:var(--radius-sm);border-left:3px solid var(--warning)">
                <h3 style="margin:0;font-size:14px">Security Tools Collection</h3>
                <p class="meta" style="margin-top:4px">Various security utilities, scripts, and tools for penetration testing, reconnaissance, and vulnerability assessment.</p>
            </div>
        </div>
    </div>

    <div class="card">
        <h2>Vulnerability Categories</h2>
        <div class="grid grid-3" style="margin-top:8px">
            <div><span class="tag" style="background:var(--danger);color:#fff">Critical</span><p class="meta" style="margin-top:4px">SQL Injection, RCE, SSTI, Command Injection</p></div>
            <div><span class="tag" style="background:#f97316;color:#fff">High</span><p class="meta" style="margin-top:4px">XSS, SSRF, XXE, Authentication Bypass</p></div>
            <div><span class="tag" style="background:var(--warning);color:#000">Medium</span><p class="meta" style="margin-top:4px">CSRF, IDOR, Broken Access Control</p></div>
            <div><span class="tag" style="background:var(--info);color:#fff">Low</span><p class="meta" style="margin-top:4px">Security Headers, Cookie Config</p></div>
            <div><span class="tag" style="background:var(--text-muted);color:#fff">Info</span><p class="meta" style="margin-top:4px">Tech Fingerprinting, Info Disclosure</p></div>
            <div><span class="tag" style="background:var(--success);color:#fff">Feature</span><p class="meta" style="margin-top:4px">JWT, File Upload, Open Redirect</p></div>
        </div>
    </div>

    <div class="card" style="text-align:center">
        <p class="meta">MVWA v2.0 &middot; Licensed under MIT &middot; For authorized testing only</p>
        <p class="meta" style="margin-top:4px">
            <a href="/admin/reset" onclick="return confirm('Reset all data to defaults?')">Reset Database to Defaults</a>
        </p>
    </div>"""
    return render_page("About", content)


# ── AUTH STATUS API (for scanner) ────────────────────────────────────

@app.route("/api/auth/status")
def auth_status():
    if "user_id" in session:
        user = current_user()
        return jsonify({"authenticated": True, "username": user["username"],
                        "role": user["role"], "user_id": user["id"]})
    return jsonify({"authenticated": False}), 401


@app.route("/api/auth/login", methods=["POST"])
def api_login():
    data = request.get_json(silent=True) or {}
    username = data.get("username", request.form.get("username", ""))
    password = data.get("password", request.form.get("password", ""))
    conn = get_db()
    row = conn.execute("SELECT * FROM users WHERE username=? AND password=?",
                       (username, password)).fetchone()
    conn.close()
    if row:
        user = dict(row)
        session["user_id"] = user["id"]
        session["username"] = user["username"]
        session["role"] = user["role"]
        return jsonify({"success": True, "username": user["username"], "role": user["role"]})
    return jsonify({"success": False, "error": "Invalid credentials"}), 401


# ── START ────────────────────────────────────────────────────────────

if __name__ == "__main__":
    init_db()
    print("[*] MVWA - M14r41 Vulnerable Web Application v2.0")
    print("[*] Starting on http://127.0.0.1:5000")
    print("[*] Accounts: admin/admin123, sarah/sarah@2024, guest/guest")
    print("[*] About: /about | Reset: /admin/reset")
    app.run(host="127.0.0.1", port=5000, debug=False)
