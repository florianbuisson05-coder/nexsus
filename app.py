
import os
import re
import ast
import hmac
import time
import sqlite3
import secrets
import socket
import platform
import subprocess

from pathlib import Path
from functools import wraps
from urllib.parse import urlparse

from flask import (
    Flask, request, redirect, session, render_template_string,
    jsonify, abort, url_for
)
from werkzeug.security import generate_password_hash, check_password_hash

try:
    import psutil
except ImportError:
    psutil = None


# ============================================================
# CONFIGURATION
# ============================================================

BASE_DIR = Path(__file__).resolve().parent
DB = BASE_DIR / "nexus.db"

app = Flask(__name__)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("HTTPS_ONLY") == "1"

secret = os.environ.get("SECRET_KEY")
secret_file = BASE_DIR / "nexus_secret.key"

if not secret:
    if secret_file.exists():
        secret = secret_file.read_text(encoding="utf-8").strip()
    else:
        secret = secrets.token_hex(32)
        secret_file.write_text(secret, encoding="utf-8")

app.secret_key = secret

PUBLIC_MODE = os.environ.get("NEXUS_PUBLIC") == "1"


# ============================================================
# BASE DE DONNÉES
# ============================================================

def connect():
    con = sqlite3.connect(DB, timeout=15)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    return con


def init_db():
    con = connect()

    con.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL
        )
    """)

    columns = [
        row["name"] for row in con.execute("PRAGMA table_info(users)")
    ]

    if "role" not in columns:
        con.execute(
            "ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'user'"
        )

    con.execute("""
        CREATE TABLE IF NOT EXISTS settings (
            name TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )
    """)

    con.execute("""
        CREATE TABLE IF NOT EXISTS bookmarks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            url TEXT NOT NULL,
            category TEXT DEFAULT 'Général',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    con.execute("""
        CREATE TABLE IF NOT EXISTS snippets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            language TEXT DEFAULT 'text',
            code TEXT NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    con.execute("""
        CREATE TABLE IF NOT EXISTS connections (
            session_id TEXT PRIMARY KEY,
            username TEXT NOT NULL,
            last_seen REAL NOT NULL
        )
    """)

    con.execute("""
        INSERT OR IGNORE INTO settings(name,value)
        VALUES ('maintenance','0')
    """)

    admin_name = os.environ.get("NEXUS_ADMIN_USER", "").strip()
    admin_password = os.environ.get("NEXUS_ADMIN_PASSWORD", "")

    if admin_name and admin_password:
        existing = con.execute(
            "SELECT id FROM users WHERE username=?",
            (admin_name,)
        ).fetchone()

        hashed = generate_password_hash(admin_password)

        if existing:
            con.execute(
                "UPDATE users SET password=?, role='admin' WHERE username=?",
                (hashed, admin_name)
            )
        else:
            con.execute(
                "INSERT INTO users(username,password,role) VALUES (?,?,?)",
                (admin_name, hashed, "admin")
            )

    con.commit()
    con.close()


init_db()


# ============================================================
# SÉCURITÉ
# ============================================================

def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("user"):
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapper


def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if session.get("role") != "admin":
            abort(403)
        return fn(*args, **kwargs)
    return wrapper


@app.before_request
def security_checks():

    if request.method == "POST":
        sent = (
            request.form.get("csrf")
            or request.headers.get("X-CSRF-Token")
        )
        expected = session.get("csrf", "")

        if not sent or not expected or not hmac.compare_digest(sent, expected):
            abort(400, "Jeton de sécurité invalide.")

    if request.endpoint not in (
        "maintenance_page", "login", "register", "static"
    ):
        con = connect()
        row = con.execute(
            "SELECT value FROM settings WHERE name='maintenance'"
        ).fetchone()

        if row and row["value"] == "1":
            if session.get("role") != "admin":
                con.close()
                return redirect(url_for("maintenance_page"))

        con.close()

    if session.get("user"):
        if "_sid" not in session:
            session["_sid"] = secrets.token_urlsafe(24)

        con = connect()
        con.execute(
            """
            INSERT INTO connections(session_id,username,last_seen)
            VALUES (?,?,?)
            ON CONFLICT(session_id)
            DO UPDATE SET username=excluded.username,
                          last_seen=excluded.last_seen
            """,
            (session["_sid"], session["user"], time.time())
        )
        con.execute(
            "DELETE FROM connections WHERE last_seen < ?",
            (time.time() - 90,)
        )
        con.commit()
        con.close()


def valid_url(value):
    try:
        parsed = urlparse(value)
        return (
            parsed.scheme in ("http", "https")
            and bool(parsed.netloc)
            and not parsed.username
            and not parsed.password
        )
    except Exception:
        return False


# ============================================================
# DESIGN NEXUS
# ============================================================

STYLE = """
*{box-sizing:border-box}
body{
 margin:0;background:#050914;color:#eafaff;
 font-family:Arial,sans-serif;
}
header{
 background:#091526;border-bottom:1px solid #087c91;
 padding:18px 25px;display:flex;justify-content:space-between;
 align-items:center;gap:12px;flex-wrap:wrap
}
.logo{
 font-size:25px;font-weight:bold;letter-spacing:5px;
 color:#00eaff;text-shadow:0 0 15px #00dfff66
}
nav{
 display:flex;gap:7px;flex-wrap:wrap;
 padding:15px;background:#08111e
}
button,a.btn{
 background:#073346;color:#00eaff;border:1px solid #087c91;
 padding:10px 14px;border-radius:7px;text-decoration:none;
 cursor:pointer;display:inline-block;margin:3px
}
button:hover,a.btn:hover{background:#10516a}
main{max-width:1200px;margin:auto;padding:22px}
.card{
 background:#0b1728;border:1px solid #16445a;
 border-radius:12px;padding:19px;margin:12px 0;
 box-shadow:0 0 20px #00dfff0b;min-width:0
}
.grid{
 display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));
 gap:12px
}
h1,h2{color:#00eaff}
input,textarea,select{
 width:100%;padding:11px;margin:7px 0;
 background:#050d18;color:white;border:1px solid #17617b;
 border-radius:6px
}
textarea{min-height:130px;font-family:Consolas,monospace}
.small{color:#8baabd;font-size:13px}
.danger{color:#ff7373}
.good{color:#57ffc2}
.number{font-size:28px;color:#00eaff;font-weight:bold}
pre{
 white-space:pre-wrap;overflow-wrap:anywhere;
 background:#030914;padding:12px;border-radius:7px;
 overflow-x:auto
}
.terminal{
 background:#02070c;color:#a6ffd9;border:1px solid #087c91;
 border-radius:9px;padding:15px;font-family:Consolas,monospace;
 min-height:180px;white-space:pre-wrap;overflow:auto
}
.command-row{display:flex;flex-wrap:wrap;gap:5px}
.chart-wrap{height:180px}
canvas{width:100%;height:180px;display:block}
.radar{
 width:min(300px,80vw);aspect-ratio:1;border:1px solid #087c91;
 border-radius:50%;margin:15px auto;position:relative;
 overflow:hidden;
 background:repeating-radial-gradient(circle,transparent 0 25px,
 #0b607344 26px 27px);
 box-shadow:0 0 25px #00dfff22
}
.radar:after{
 content:"";position:absolute;inset:0;border-radius:50%;
 background:conic-gradient(transparent 0 300deg,#00eaff77 360deg);
 animation:scan 4s linear infinite
}
@keyframes scan{to{transform:rotate(360deg)}}
footer{text-align:center;padding:25px;color:#56788c;font-size:12px}
@media(max-width:650px){
 main{padding:12px}
 header{padding:14px}
 nav{padding:8px}
}
"""

PAGE = """
<!doctype html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="csrf-token" content="{{ csrf_token() }}">
<title>NEXUS 3.0</title>
<style>""" + STYLE + """</style>
</head>
<body>
<header>
 <div>
  <div class="logo">✦ NEXUS</div>
  <div class="small">CONTROL CENTER // VERSION 3.0</div>
 </div>
 <div>Connecté : <b>{{ user }}</b> · {{ role }}</div>
</header>
<nav>
 <a class="btn" href="/">Dashboard</a>
 <a class="btn" href="/terminal">Terminal</a>
 <a class="btn" href="/monitor">Moniteur</a>
 <a class="btn" href="/radar">Radar</a>
 <a class="btn" href="/network">Réseau</a>
 <a class="btn" href="/tools">Outils</a>
 <a class="btn" href="/bookmarks">Bookmarks</a>
 <a class="btn" href="/code">NEXUS CODE</a>
 {% if admin %}<a class="btn" href="/admin">Administration</a>{% endif %}
 <a class="btn" href="/settings">Paramètres</a>
 <a class="btn" href="/logout">Déconnexion</a>
</nav>
<main>{{ content|safe }}</main>
<footer>NEXUS 3.0 · CYBER CONTROL SYSTEM</footer>
<script>
async function nexusPost(url, data) {
 const token=document.querySelector('meta[name="csrf-token"]').content;
 return fetch(url,{
  method:"POST",
  headers:{"Content-Type":"application/json","X-CSRF-Token":token},
  body:JSON.stringify(data || {})
 });
}
async function heartbeat(){
 try{await fetch("/api/heartbeat")}catch(e){}
}
setInterval(heartbeat,20000);
heartbeat();
</script>
</body>
</html>
"""

LOGIN_PAGE = """
<!doctype html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>NEXUS LOGIN</title>
<style>
""" + STYLE + """
body{min-height:100vh;display:grid;place-items:center}
.box{width:min(410px,92vw);background:#0b1728;
border:1px solid #087c91;padding:28px;border-radius:14px}
</style>
</head>
<body>
<div class="box">
 <div class="logo">✦ NEXUS</div>
 <h2>{{ title }}</h2>
 {% if error %}<p class="danger">{{ error }}</p>{% endif %}
 <form method="post">
  <input type="hidden" name="csrf" value="{{ csrf_token() }}">
  <input name="username" placeholder="Identifiant" required minlength="3">
  <input name="password" type="password" placeholder="Mot de passe" required>
  <button type="submit">Continuer</button>
 </form>
 <p><a href="{{ other_url }}">{{ other_text }}</a></p>
</div>
</body>
</html>
"""


def page(template, **kwargs):
    body = render_template_string(template, **kwargs)
    return render_template_string(
        PAGE,
        content=body,
        user=session.get("user", ""),
        role=(
            "ADMINISTRATEUR"
            if session.get("role") == "admin"
            else "UTILISATEUR"
        ),
        admin=session.get("role") == "admin"
    )


# ============================================================
# CONNEXION ET INSCRIPTION
# ============================================================

@app.route("/register", methods=["GET", "POST"])
def register():
    error = ""

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not re.fullmatch(r"[A-Za-z0-9_-]{3,24}", username):
            error = "Identifiant invalide : 3 à 24 caractères."
        elif len(password) < 10:
            error = "Le mot de passe doit contenir au moins 10 caractères."
        else:
            con = connect()
            try:
                con.execute(
                    "INSERT INTO users(username,password,role) VALUES (?,?,?)",
                    (username, generate_password_hash(password), "user")
                )
                con.commit()
                session.clear()
                session["user"] = username
                session["role"] = "user"
                csrf_token()
                return redirect("/")
            except sqlite3.IntegrityError:
                error = "Cet identifiant existe déjà."
            finally:
                con.close()

    return render_template_string(
        LOGIN_PAGE,
        title="Créer un compte",
        error=error,
        other_url="/login",
        other_text="Déjà inscrit ? Connexion"
    )


@app.route("/login", methods=["GET", "POST"])
def login():
    error = ""

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        con = connect()
        user = con.execute(
            "SELECT username,password,role FROM users WHERE username=?",
            (username,)
        ).fetchone()
        con.close()

        if user and check_password_hash(user["password"], password):
            session.clear()
            session["user"] = user["username"]
            session["role"] = user["role"]
            session["_sid"] = secrets.token_urlsafe(24)
            csrf_token()
            return redirect("/")

        error = "Identifiants incorrects."

    return render_template_string(
        LOGIN_PAGE,
        title="Connexion",
        error=error,
        other_url="/register",
        other_text="Créer un compte"
    )


@app.route("/logout")
def logout():
    sid = session.get("_sid")

    if sid:
        con = connect()
        con.execute("DELETE FROM connections WHERE session_id=?", (sid,))
        con.commit()
        con.close()

    session.clear()
    return redirect("/login")


# ============================================================
# MAINTENANCE
# ============================================================

@app.route("/maintenance")
def maintenance_page():
    return render_template_string("""
    <!doctype html>
    <html lang="fr"><meta charset="utf-8">
    <title>NEXUS maintenance</title>
    <style>""" + STYLE + """
    body{display:grid;place-items:center;min-height:100vh}
    .card{max-width:600px;text-align:center;padding:40px}
    </style>
    <div class="card">
      <div class="logo">✦ NEXUS</div>
      <h1>Maintenance en cours</h1>
      <p>NEXUS est temporairement en maintenance.</p>
      <p class="small">Merci de revenir un peu plus tard.</p>
    </div>
    </html>
    """)


# ============================================================
# DASHBOARD
# ============================================================

@app.route("/")
@login_required
def home():
    con = connect()

    users = con.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    bookmarks = con.execute("SELECT COUNT(*) FROM bookmarks").fetchone()[0]
    snippets = con.execute("SELECT COUNT(*) FROM snippets").fetchone()[0]

    connections = con.execute(
        "SELECT COUNT(*) FROM connections WHERE last_seen > ?",
        (time.time() - 90,)
    ).fetchone()[0]

    con.close()

    return page("""
    <h1>Dashboard</h1>
    <p>Bienvenue dans ton centre de contrôle NEXUS.</p>
    <div class="grid">
      <div class="card"><h2>{{ users }}</h2>Utilisateurs inscrits</div>
      <div class="card"><h2>{{ bookmarks }}</h2>Bookmarks publiés</div>
      <div class="card"><h2>{{ snippets }}</h2>Codes publiés</div>
      <div class="card"><h2>{{ connections }}</h2>Connexions récentes</div>
    </div>
    <div class="card">
      <h2>Bienvenue sur NEXUS 3.0</h2>
      <p>Ton espace central pour les favoris, les codes et les outils.</p>
      <p class="good">● Interface opérationnelle</p>
      <p class="good">● Base de données connectée</p>
    </div>
    """, users=users, bookmarks=bookmarks,
         snippets=snippets, connections=connections)


# ============================================================
# TERMINAL SÉCURISÉ
# ============================================================

@app.route("/terminal")
@login_required
def terminal():
    return page("""
    <h1>Terminal CMD sécurisé</h1>
    <div class="card">
      <p class="small">Commandes prédéfinies uniquement. Désactivé en mode public.</p>
      <div class="command-row">
        {% for cmd in commands %}
        <button onclick="runCommand('{{ cmd }}')">{{ cmd }}</button>
        {% endfor %}
      </div>
      <pre class="terminal" id="terminalOutput">NEXUS TERMINAL
Sélectionne une commande.</pre>
      <p id="cmdStatus" class="small"></p>
    </div>
    <script>
    async function runCommand(command){
      const out=document.getElementById("terminalOutput");
      const status=document.getElementById("cmdStatus");
      out.textContent="> "+command+"\\nChargement...";
      try{
        const r=await nexusPost("/api/command",{command:command});
        const d=await r.json();
        out.textContent="> "+command+"\\n\\n"+(d.output||d.error||"Aucune sortie");
        status.textContent=d.ok?"Terminé":"Commande refusée";
      }catch(e){out.textContent="Erreur de communication";}
    }
    </script>
    """, commands=[
        "whoami", "hostname", "ipconfig",
        "systeminfo", "tasklist", "getmac", "ver"
    ])


@app.route("/api/command", methods=["POST"])
@login_required
def api_command():
    if PUBLIC_MODE:
        return jsonify(
            ok=False,
            error="Terminal désactivé sur le site public."
        ), 403

    data = request.get_json(silent=True) or {}
    command = data.get("command", "")

    allowed = {
        "whoami": ["whoami"],
        "hostname": ["hostname"],
        "ipconfig": ["ipconfig"],
        "systeminfo": ["systeminfo"],
        "tasklist": ["tasklist"],
        "getmac": ["getmac"],
        "ver": ["cmd", "/c", "ver"]
    }

    if command not in allowed:
        return jsonify(ok=False, error="Commande non autorisée."), 400

    try:
        result = subprocess.run(
            allowed[command],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=12,
            shell=False,
            cwd=str(BASE_DIR)
        )

        output = (result.stdout or "") + (result.stderr or "")

        return jsonify(
            ok=True,
            output=output[:14000] or "(Aucune sortie)",
            returncode=result.returncode
        )

    except subprocess.TimeoutExpired:
        return jsonify(ok=False, error="Délai dépassé."), 504
    except Exception:
        return jsonify(ok=False, error="Impossible d'exécuter la commande."), 500


# ============================================================
# MONITEUR SYSTÈME
# ============================================================


@app.route("/monitor")
@login_required
def monitor():
    return page("""
    <style>
    .control-panel{
        background:linear-gradient(135deg,#071426,#101d35);
        border:1px solid #087caa;
        border-radius:16px;
        padding:20px;
        box-shadow:0 0 25px #00dfff18;
    }
    .monitor-grid{
        display:grid;
        grid-template-columns:repeat(auto-fit,minmax(230px,1fr));
        gap:15px;
    }
    .gauge{
        width:180px;
        height:180px;
        border-radius:50%;
        margin:20px auto;
        display:grid;
        place-items:center;
        background:conic-gradient(#00eaff 0deg,#00eaff 0deg,#142c40 0deg);
        box-shadow:0 0 25px #00eaff33;
        transition:background .5s;
    }
    .gauge-inner{
        width:145px;
        height:145px;
        border-radius:50%;
        background:#081426;
        display:grid;
        place-content:center;
        text-align:center;
        border:1px solid #087caa;
    }
    .gauge-value{
        font-size:35px;
        color:#00eaff;
        font-weight:bold;
    }
    .gauge-label{
        font-size:12px;
        color:#83c9df;
        letter-spacing:3px;
    }
    .scan-line{
        height:3px;
        width:100%;
        background:linear-gradient(90deg,transparent,#00eaff,transparent);
        animation:scanline 2s linear infinite;
        margin:15px 0;
    }
    @keyframes scanline{
        from{transform:translateX(-100%)}
        to{transform:translateX(100%)}
    }
    .panel-button{
        background:#071e32;
        border:1px solid #008eb5;
        color:#00eaff;
        padding:13px;
        border-radius:8px;
        cursor:pointer;
        min-width:105px;
        transition:.2s;
    }
    .panel-button:hover{
        background:#07506b;
        box-shadow:0 0 15px #00eaff66;
        transform:translateY(-2px);
    }
    .panel-button.active{
        background:#07506b;
        color:white;
        box-shadow:0 0 15px #00eaff66;
    }
    .status-light{
        display:inline-block;
        width:9px;
        height:9px;
        border-radius:50%;
        background:#42ff9e;
        box-shadow:0 0 10px #42ff9e;
        margin-right:7px;
    }
    .system-line{
        display:flex;
        justify-content:space-between;
        border-bottom:1px solid #16445a;
        padding:10px 0;
        gap:10px;
    }
    .bar-background{
        height:9px;
        background:#142c40;
        border-radius:10px;
        overflow:hidden;
        margin-top:7px;
    }
    .bar-fill{
        height:100%;
        width:0%;
        background:linear-gradient(90deg,#087caa,#00eaff);
        transition:width .5s;
        box-shadow:0 0 12px #00eaff;
    }
    #cpuChart{
        width:100%;
        height:150px;
        display:block;
    }
    .alert-text{color:#ff7373}
    .tiny{font-size:11px;color:#7198ad}
    </style>

    <h1>◈ NEXUS SYSTEM MONITOR</h1>
    <p class="small">CENTRE DE SURVEILLANCE · PROCESSEUR ET MÉMOIRE</p>

    <div class="scan-line"></div>

    <div class="monitor-grid">

      <div class="control-panel">
        <h2>◉ CPU CORE</h2>
        <div class="gauge" id="cpuGauge">
          <div class="gauge-inner">
            <div class="gauge-value" id="cpuValue">--%</div>
            <div class="gauge-label">PROCESSOR</div>
          </div>
        </div>
        <div class="system-line">
          <span>Charge CPU</span>
          <b id="cpuText">En attente</b>
        </div>
        <div class="bar-background">
          <div class="bar-fill" id="cpuBar"></div>
        </div>
      </div>

      <div class="control-panel">
        <h2>◈ MEMORY CORE</h2>
        <div class="gauge" id="ramGauge">
          <div class="gauge-inner">
            <div class="gauge-value" id="ramValue">--%</div>
            <div class="gauge-label">MEMORY</div>
          </div>
        </div>
        <div class="system-line">
          <span>RAM utilisée</span>
          <b id="ramText">En attente</b>
        </div>
        <div class="bar-background">
          <div class="bar-fill" id="ramBar"></div>
        </div>
      </div>

    </div>

    <div class="control-panel" style="margin-top:15px">
      <h2>▤ LIVE PERFORMANCE GRAPH</h2>
      <canvas id="cpuChart"></canvas>
      <div class="tiny">Historique des mesures CPU en temps réel</div>
    </div>

    <div class="control-panel" style="margin-top:15px">
      <h2>◈ CONTROL DECK</h2>
      <p class="small">Commandes visuelles du panneau NEXUS</p>

      <div style="display:flex;flex-wrap:wrap;gap:8px">
        <button class="panel-button" onclick="runScan()" id="scanBtn">
          ◉ SCAN
        </button>
        <button class="panel-button" onclick="toggleTurbo()" id="turboBtn">
          ⚡ TURBO
        </button>
        <button class="panel-button" onclick="togglePause()" id="pauseBtn">
          Ⅱ PAUSE
        </button>
        <button class="panel-button" onclick="resetPanel()">
          ↻ RESET
        </button>
        <button class="panel-button" onclick="testAlert()">
          ⚠ ALERTE
        </button>
      </div>

      <div class="system-line" style="margin-top:15px">
        <span>État du système</span>
        <b id="systemStatus" class="good">OPÉRATIONNEL</b>
      </div>
      <div class="system-line">
        <span>Mode visuel</span>
        <b id="modeStatus">NORMAL</b>
      </div>
      <div class="system-line">
        <span>Dernière mesure</span>
        <b id="lastUpdate">En attente</b>
      </div>
      <p id="panelMessage" class="small">
        Système prêt. En attente de commande.
      </p>
    </div>

    <div class="control-panel" style="margin-top:15px">
      <h2>▣ SYSTEM INFORMATION</h2>
      <div class="system-line">
        <span>Nom du PC</span><b id="pcName">--</b>
      </div>
      <div class="system-line">
        <span>Processeur</span><b>Mesure CPU système</b>
      </div>
      <div class="system-line">
        <span>Surveillance</span><b><span class="status-light"></span>ACTIVE</b>
      </div>
      <div class="system-line">
        <span>Version</span><b>NEXUS 3.0</b>
      </div>
    </div>

    <script>
    let cpuHistory=[];
    let paused=false;
    let turbo=false;
    let alertTimer=null;

    function setGauge(id,value){
      const angle=value*3.6;
      document.getElementById(id).style.background=
        "conic-gradient(#00eaff 0deg,#00eaff "+angle+
        "deg,#142c40 "+angle+"deg)";
    }

    function drawGraph(){
      const canvas=document.getElementById("cpuChart");
      const ctx=canvas.getContext("2d");
      const width=canvas.clientWidth;
      const height=150;
      const ratio=window.devicePixelRatio||1;

      canvas.width=width*ratio;
      canvas.height=height*ratio;
      ctx.scale(ratio,ratio);
      ctx.clearRect(0,0,width,height);

      ctx.strokeStyle="#16445a";
      ctx.lineWidth=1;

      for(let i=1;i<5;i++){
        ctx.beginPath();
        ctx.moveTo(0,height*i/5);
        ctx.lineTo(width,height*i/5);
        ctx.stroke();
      }

      if(cpuHistory.length<2)return;

      ctx.beginPath();
      ctx.strokeStyle="#00eaff";
      ctx.lineWidth=2;
      ctx.shadowBlur=10;
      ctx.shadowColor="#00eaff";

      cpuHistory.forEach((value,index)=>{
        const x=index*width/(cpuHistory.length-1);
        const y=height-(value/100)*(height-12)-6;
        if(index===0)ctx.moveTo(x,y);
        else ctx.lineTo(x,y);
      });

      ctx.stroke();
      ctx.shadowBlur=0;
    }

    async function updateStats(){
      if(paused)return;

      try{
        const response=await fetch("/api/stats");
        const data=await response.json();

        if(data.cpu!==null){
          const cpu=Math.max(0,Math.min(100,data.cpu));
          document.getElementById("cpuValue").textContent=cpu+"%";
          document.getElementById("cpuText").textContent=cpu+"%";
          document.getElementById("cpuBar").style.width=cpu+"%";
          setGauge("cpuGauge",cpu);

          cpuHistory.push(cpu);
          if(cpuHistory.length>35)cpuHistory.shift();
        }

        if(data.ram!==null){
          const ram=Math.max(0,Math.min(100,data.ram));
          document.getElementById("ramValue").textContent=ram+"%";
          document.getElementById("ramText").textContent=ram+"%";
          document.getElementById("ramBar").style.width=ram+"%";
          setGauge("ramGauge",ram);
        }

        document.getElementById("lastUpdate").textContent=
          new Date().toLocaleTimeString("fr-FR");

        document.getElementById("pcName").textContent=
          location.hostname==="localhost"?"Ordinateur local":location.hostname;

        drawGraph();

      }catch(error){
        document.getElementById("systemStatus").textContent="CONNEXION PERDUE";
        document.getElementById("systemStatus").className="alert-text";
      }
    }

    function runScan(){
      const message=document.getElementById("panelMessage");
      const status=document.getElementById("systemStatus");
      const button=document.getElementById("scanBtn");

      button.classList.add("active");
      message.textContent="Analyse visuelle du système en cours...";
      status.textContent="SCAN EN COURS";

      setTimeout(()=>{
        button.classList.remove("active");
        status.textContent="OPÉRATIONNEL";
        message.textContent="Analyse terminée. Mesures actualisées.";
        updateStats();
      },1800);
    }

    function toggleTurbo(){
      turbo=!turbo;
      document.getElementById("turboBtn").classList.toggle("active",turbo);
      document.getElementById("modeStatus").textContent=
        turbo?"TURBO VISUEL":"NORMAL";

      document.getElementById("panelMessage").textContent=
        turbo?"Mode turbo visuel activé.":"Mode normal rétabli.";
    }

    function togglePause(){
      paused=!paused;

      document.getElementById("pauseBtn").textContent=
        paused?"▶ REPRENDRE":"Ⅱ PAUSE";

      document.getElementById("pauseBtn").classList.toggle("active",paused);

      document.getElementById("systemStatus").textContent=
        paused?"MESURES EN PAUSE":"OPÉRATIONNEL";

      document.getElementById("panelMessage").textContent=
        paused?"Actualisation des graphiques suspendue.":
        "Actualisation reprise.";

      if(!paused)updateStats();
    }

    function resetPanel(){
      cpuHistory=[];
      drawGraph();
      paused=false;
      turbo=false;

      document.getElementById("pauseBtn").textContent="Ⅱ PAUSE";
      document.getElementById("pauseBtn").classList.remove("active");
      document.getElementById("turboBtn").classList.remove("active");
      document.getElementById("modeStatus").textContent="NORMAL";
      document.getElementById("systemStatus").textContent="OPÉRATIONNEL";
      document.getElementById("panelMessage").textContent="Panneau réinitialisé.";

      updateStats();
    }

    function testAlert(){
      const message=document.getElementById("panelMessage");
      const status=document.getElementById("systemStatus");

      message.textContent="TEST D'ALERTE VISUELLE : aucune panne détectée.";
      status.textContent="TEST ALERTE";
      status.className="alert-text";

      clearTimeout(alertTimer);
      alertTimer=setTimeout(()=>{
        status.textContent="OPÉRATIONNEL";
        status.className="good";
      },2500);
    }

    updateStats();
    setInterval(updateStats,2500);
    window.addEventListener("resize",drawGraph);
    </script>
    """)

@login_required
def monitor():
    return page("""
    <h1>Moniteur système</h1>
    <div class="grid">
      <div class="card">
        <h2>CPU</h2>
        <div class="number" id="cpuValue">--</div>
        <div class="chart-wrap"><canvas id="cpuChart"></canvas></div>
      </div>
      <div class="card">
        <h2>RAM</h2>
        <div class="number" id="ramValue">--</div>
        <div class="chart-wrap"><canvas id="ramChart"></canvas></div>
      </div>
    </div>
    <p class="small">Actualisation automatique. psutil est nécessaire pour les mesures.</p>
    <script>
    let cpuHistory=[],ramHistory=[];

    function draw(id,values){
      const c=document.getElementById(id);
      const ctx=c.getContext("2d");
      const w=c.clientWidth,h=c.clientHeight;
      const dpr=window.devicePixelRatio||1;
      c.width=w*dpr;c.height=h*dpr;
      ctx.scale(dpr,dpr);
      ctx.clearRect(0,0,w,h);
      ctx.strokeStyle="#18384b";

      for(let i=1;i<4;i++){
        ctx.beginPath();
        ctx.moveTo(0,h*i/4);
        ctx.lineTo(w,h*i/4);
        ctx.stroke();
      }

      if(values.length<2)return;

      ctx.strokeStyle="#00eaff";
      ctx.lineWidth=2;
      ctx.beginPath();

      values.forEach((v,i)=>{
        const x=i*w/(values.length-1);
        const y=h-(v/100)*(h-12)-6;
        if(i===0)ctx.moveTo(x,y);
        else ctx.lineTo(x,y);
      });

      ctx.stroke();
    }

    async function loadStats(){
      try{
        const r=await fetch("/api/stats");
        const d=await r.json();

        document.getElementById("cpuValue").textContent=
          d.cpu===null?"N/D":d.cpu+"%";

        document.getElementById("ramValue").textContent=
          d.ram===null?"N/D":d.ram+"%";

        if(d.cpu!==null){
          cpuHistory.push(d.cpu);
          if(cpuHistory.length>24)cpuHistory.shift();
        }

        if(d.ram!==null){
          ramHistory.push(d.ram);
          if(ramHistory.length>24)ramHistory.shift();
        }

        draw("cpuChart",cpuHistory);
        draw("ramChart",ramHistory);
      }catch(e){}
    }

    loadStats();
    setInterval(loadStats,2500);
    </script>
    """)


@app.route("/api/stats")
@login_required
def api_stats():
    cpu = None
    ram = None

    if psutil:
        try:
            cpu = round(psutil.cpu_percent(interval=0.1), 1)
            ram = round(psutil.virtual_memory().percent, 1)
        except Exception:
            pass

    return jsonify(
        cpu=cpu,
        ram=ram,
        psutil_available=bool(psutil)
    )


# ============================================================
# RADAR
# ============================================================

@app.route("/radar")
@login_required
def radar():
    return page("""
    <h1>Radar NEXUS</h1>
    <div class="card" style="text-align:center">
      <div class="radar"></div>
      <p class="good">SCAN VISUEL EN COURS</p>
      <p class="small">
        Animation décorative : ce radar ne détecte pas réellement les appareils.
      </p>
    </div>
    """)


# ============================================================
# RÉSEAU
# ============================================================

def local_ip():
    ip = "127.0.0.1"
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    try:
        sock.connect(("192.0.2.1", 80))
        ip = sock.getsockname()[0]
    except Exception:
        pass
    finally:
        sock.close()

    return ip


@app.route("/network")
@login_required
def network():
    con = connect()

    rows = con.execute(
        "SELECT username,last_seen FROM connections ORDER BY last_seen DESC"
    ).fetchall()

    con.close()

    return page("""
    <h1>NEXUS NETWORK</h1>
    <div class="card">
      <h2>Ordinateur du serveur</h2>
      <p>{{ hostname }}</p>
      <p>{{ platform_name }}</p>
      <p>Adresse IP locale : {{ ip }}</p>
    </div>
    <div class="card">
      <h2>Sessions récentes</h2>
      {% for row in rows %}
        <p>{{ row.username }} · activité récente</p>
      {% else %}
        <p>Aucune session enregistrée.</p>
      {% endfor %}
      <p class="small">
        Les sessions expirent après 90 secondes sans activité.
      </p>
    </div>
    """,
    hostname=socket.gethostname(),
    platform_name=platform.system() + " " + platform.release(),
    ip=local_ip(),
    rows=rows)


@app.route("/api/heartbeat")
@login_required
def heartbeat():
    return jsonify(ok=True, time=int(time.time()))


# ============================================================
# OUTILS
# ============================================================

ALLOWED_OPERATORS = {
    ast.Add: lambda a, b: a + b,
    ast.Sub: lambda a, b: a - b,
    ast.Mult: lambda a, b: a * b,
    ast.Div: lambda a, b: a / b,
    ast.Mod: lambda a, b: a % b,
    ast.Pow: lambda a, b: a ** b,
    ast.USub: lambda a: -a,
    ast.UAdd: lambda a: a
}


def safe_calculate(expression):
    if len(expression) > 100:
        raise ValueError("Expression trop longue")

    tree = ast.parse(expression, mode="eval")

    def visit(node):
        if isinstance(node, ast.Expression):
            return visit(node.body)

        if isinstance(node, ast.Constant) and type(node.value) in (int, float):
            return node.value

        if isinstance(node, ast.UnaryOp) and type(node.op) in ALLOWED_OPERATORS:
            return ALLOWED_OPERATORS[type(node.op)](visit(node.operand))

        if isinstance(node, ast.BinOp) and type(node.op) in ALLOWED_OPERATORS:
            left = visit(node.left)
            right = visit(node.right)

            if isinstance(node.op, ast.Pow) and abs(right) > 10:
                raise ValueError("Puissance trop élevée")

            result = ALLOWED_OPERATORS[type(node.op)](left, right)

            if abs(result) > 10**15:
                raise ValueError("Résultat trop grand")

            return result

        raise ValueError("Expression non autorisée")

    result = visit(tree)

    if (
        not isinstance(result, (int, float))
        or not abs(result) < float("inf")
    ):
        raise ValueError("Résultat invalide")

    return result


@app.route("/tools")
@login_required
def tools_page():
    return page("""
    <h1>Boîte à outils</h1>
    <div class="grid">
      <div class="card">
        <h2>Calculatrice</h2>
        <input id="calc" placeholder="Exemple : 25*4+10">
        <button onclick="calculate()">Calculer</button>
        <p id="calcresult" class="good"></p>
      </div>
      <div class="card">
        <h2>Générateur de mot de passe</h2>
        <button onclick="password()">Générer</button>
        <p id="passresult" class="good"></p>
        <button onclick="copyPassword()">Copier</button>
      </div>
      <div class="card">
        <h2>Horloge</h2>
        <div class="number" id="clock"></div>
      </div>
    </div>
    <script>
    async function calculate(){
      const expression=document.getElementById("calc").value;
      const r=await nexusPost("/api/calculate",{expression:expression});
      const d=await r.json();
      document.getElementById("calcresult").textContent=
        d.ok?d.result:d.error;
    }

    function password(){
      const chars="ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%";
      const a=new Uint32Array(20);
      crypto.getRandomValues(a);
      let p="";
      for(let i=0;i<18;i++)p+=chars[a[i]%chars.length];
      document.getElementById("passresult").textContent=p;
    }

    function copyPassword(){
      const p=document.getElementById("passresult").textContent;
      if(p)navigator.clipboard.writeText(p);
    }

    function tick(){
      document.getElementById("clock").textContent=
        new Date().toLocaleString("fr-FR");
    }

    tick();
    setInterval(tick,1000);
    </script>
    """)


@app.route("/api/calculate", methods=["POST"])
@login_required
def api_calculate():
    data = request.get_json(silent=True) or {}

    try:
        result = safe_calculate(str(data.get("expression", "")))
        return jsonify(ok=True, result=result)
    except Exception:
        return jsonify(
            ok=False,
            error="Calcul invalide ou non autorisé."
        ), 400


# ============================================================
# BOOKMARKS
# ============================================================

@app.route("/bookmarks", methods=["GET", "POST"])
@login_required
def bookmarks():
    error = ""
    con = connect()

    if request.method == "POST":
        if session.get("role") != "admin":
            con.close()
            abort(403)

        action = request.form.get("action")

        if action == "add":
            title = request.form.get("title", "").strip()
            url = request.form.get("url", "").strip()
            category = request.form.get("category", "Général").strip()[:40]

            if title and valid_url(url):
                con.execute(
                    "INSERT INTO bookmarks(title,url,category) VALUES (?,?,?)",
                    (title[:80], url, category or "Général")
                )
                con.commit()
            else:
                error = "Titre ou adresse web invalide."

        elif action == "delete":
            con.execute(
                "DELETE FROM bookmarks WHERE id=?",
                (request.form.get("id", type=int),)
            )
            con.commit()

    items = con.execute(
        "SELECT * FROM bookmarks ORDER BY id DESC"
    ).fetchall()

    con.close()

    return page("""
    <h1>NEXUS BOOKMARKS</h1>
    {% if error %}<p class="danger">{{ error }}</p>{% endif %}

    {% if admin %}
    <div class="card">
      <h2>Ajouter un bookmark</h2>
      <form method="post">
        <input type="hidden" name="csrf" value="{{ csrf_token() }}">
        <input type="hidden" name="action" value="add">
        <input name="title" placeholder="Nom du site" required>
        <input name="url" type="url" placeholder="https://exemple.com" required>
        <input name="category" placeholder="Catégorie">
        <button>Publier</button>
      </form>
    </div>
    {% endif %}

    <div class="grid">
    {% for item in items %}
      <div class="card">
        <h2>{{ item.title }}</h2>
        <p class="small">{{ item.category }}</p>
        <a class="btn" href="{{ item.url }}" target="_blank" rel="noopener noreferrer">Ouvrir</a>

        {% if admin %}
        <form method="post">
          <input type="hidden" name="csrf" value="{{ csrf_token() }}">
          <input type="hidden" name="action" value="delete">
          <input type="hidden" name="id" value="{{ item.id }}">
          <button>Supprimer</button>
        </form>
        {% endif %}
      </div>
    {% else %}
      <p>Aucun bookmark publié.</p>
    {% endfor %}
    </div>
    """,
    items=items,
    admin=session.get("role") == "admin",
    error=error)


# ============================================================
# NEXUS CODE
# ============================================================

@app.route("/code", methods=["GET", "POST"])
@login_required
def code_library():
    con = connect()

    if request.method == "POST":
        if session.get("role") != "admin":
            con.close()
            abort(403)

        action = request.form.get("action")

        if action == "add":
            title = request.form.get("title", "").strip()
            language = request.form.get("language", "text").strip()[:30]
            code = request.form.get("code", "")

            if title and code:
                con.execute(
                    "INSERT INTO snippets(title,language,code) VALUES (?,?,?)",
                    (title[:100], language, code[:30000])
                )
                con.commit()

        elif action == "delete":
            con.execute(
                "DELETE FROM snippets WHERE id=?",
                (request.form.get("id", type=int),)
            )
            con.commit()

    items = con.execute(
        "SELECT * FROM snippets ORDER BY id DESC"
    ).fetchall()

    con.close()

    return page("""
    <h1>NEXUS CODE</h1>
    <p>Bibliothèque de codes publiés par l'administrateur.</p>

    {% if admin %}
    <div class="card">
      <h2>Publier un code</h2>
      <form method="post">
        <input type="hidden" name="csrf" value="{{ csrf_token() }}">
        <input type="hidden" name="action" value="add">
        <input name="title" placeholder="Titre du code" required>
        <input name="language" placeholder="Langage : Python, HTML...">
        <textarea name="code" placeholder="Colle ton code ici" required></textarea>
        <button>Publier le code</button>
      </form>
    </div>
    {% endif %}

    {% for item in items %}
    <div class="card">
      <h2>{{ item.title }}</h2>
      <p class="small">{{ item.language }}</p>
      <pre>{{ item.code }}</pre>

      {% if admin %}
      <form method="post">
        <input type="hidden" name="csrf" value="{{ csrf_token() }}">
        <input type="hidden" name="action" value="delete">
        <input type="hidden" name="id" value="{{ item.id }}">
        <button>Supprimer</button>
      </form>
      {% endif %}
    </div>
    {% else %}
    <p>Aucun code publié.</p>
    {% endfor %}
    """,
    items=items,
    admin=session.get("role") == "admin")


# ============================================================
# ADMINISTRATION
# ============================================================

@app.route("/admin", methods=["GET", "POST"])
@login_required
@admin_required
def admin():
    con = connect()

    if request.method == "POST":
        action = request.form.get("action")

        if action == "maintenance":
            value = "1" if request.form.get("value") == "1" else "0"

            con.execute(
                "UPDATE settings SET value=? WHERE name='maintenance'",
                (value,)
            )
            con.commit()

        elif action == "delete_user":
            user_id = request.form.get("user_id", type=int)

            con.execute(
                "DELETE FROM users WHERE id=? AND role!='admin'",
                (user_id,)
            )
            con.commit()

    users = con.execute(
        "SELECT id,username,role FROM users ORDER BY id"
    ).fetchall()

    maintenance = con.execute(
        "SELECT value FROM settings WHERE name='maintenance'"
    ).fetchone()["value"]

    con.close()

    return page("""
    <h1>Centre administrateur</h1>

    <div class="card">
      <h2>Mode maintenance</h2>
      <p>État :
        <b>{{ "ACTIVÉ" if maintenance == "1" else "DÉSACTIVÉ" }}</b>
      </p>
      <form method="post">
        <input type="hidden" name="csrf" value="{{ csrf_token() }}">
        <input type="hidden" name="action" value="maintenance">
        <input type="hidden" name="value" value="{{ "0" if maintenance == "1" else "1" }}">
        <button>
          {{ "Remettre NEXUS en ligne" if maintenance == "1" else "Activer la maintenance" }}
        </button>
      </form>
    </div>

    <div class="card">
      <h2>Comptes inscrits</h2>
      {% for u in users %}
      <p>{{ u.username }} · {{ u.role }}</p>

      {% if u.role != "admin" %}
      <form method="post">
        <input type="hidden" name="csrf" value="{{ csrf_token() }}">
        <input type="hidden" name="action" value="delete_user">
        <input type="hidden" name="user_id" value="{{ u.id }}">
        <button>Supprimer ce compte</button>
      </form>
      {% endif %}
      {% endfor %}
    </div>

    <div class="card">
      <h2>Publications</h2>
      <p>Seul l'administrateur peut publier.</p>
      <a class="btn" href="/bookmarks">Gérer les bookmarks</a>
      <a class="btn" href="/code">Gérer les codes</a>
    </div>
    """,
    users=users,
    maintenance=maintenance)


# ============================================================
# PARAMÈTRES
# ============================================================

@app.route("/settings")
@login_required
def settings_page():
    return page("""
    <h1>Paramètres</h1>
    <div class="card">
      <h2>Couleur de l'interface</h2>
      <button onclick="setColor('#00eaff')">Cyan</button>
      <button onclick="setColor('#b45cff')">Violet</button>
      <button onclick="setColor('#42ff9e')">Vert</button>
      <button onclick="setColor('#ff9d42')">Orange</button>
      <p class="small">Personnalisation visuelle de cette page.</p>
    </div>

    <script>
    function setColor(color){
      document.querySelectorAll("h1,h2,.logo,.number").forEach(
        element=>element.style.color=color
      );
    }
    </script>
    """)


# ============================================================
# PAGES D'ERREUR
# ============================================================

@app.errorhandler(400)
def bad_request(error):
    return "Requête refusée : recharge la page et réessaie.", 400


@app.errorhandler(403)
def forbidden(error):
    return "Accès refusé : fonction réservée à l'administrateur.", 403


@app.errorhandler(404)
def not_found(error):
    return "Page introuvable dans NEXUS.", 404


# ============================================================
# DÉMARRAGE
# ============================================================

if __name__ == "__main__":
    host = "0.0.0.0" if PUBLIC_MODE else "127.0.0.1"
    app.run(
        host=host,
        port=int(os.environ.get("PORT", "5000")),
        debug=False
    )
