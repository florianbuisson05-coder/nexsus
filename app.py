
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
    jsonify, abort, url_for, send_from_directory, Response
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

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
SOUND_DIR = BASE_DIR / "uploads" / "sounds"
SOUND_DIR.mkdir(parents=True, exist_ok=True)
WALLPAPER_DIR = BASE_DIR / "uploads" / "wallpapers"
WALLPAPER_DIR.mkdir(parents=True, exist_ok=True)
app.config["MAX_CONTENT_LENGTH"] = 20 * 1024 * 1024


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
        CREATE TABLE IF NOT EXISTS deleted_accounts (
            username TEXT PRIMARY KEY,
            deleted_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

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
        CREATE TABLE IF NOT EXISTS sounds (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            filename TEXT NOT NULL,
            color TEXT NOT NULL DEFAULT '#2866b2',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    con.execute("""
        CREATE TABLE IF NOT EXISTS wallpapers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            filename TEXT NOT NULL,
            category TEXT NOT NULL DEFAULT 'Divers',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)
    # Migration douce : conserve les anciens wallpapers déjà enregistrés.
    wallpaper_columns = {row[1] for row in con.execute("PRAGMA table_info(wallpapers)").fetchall()}
    if "category" not in wallpaper_columns:
        con.execute("ALTER TABLE wallpapers ADD COLUMN category TEXT NOT NULL DEFAULT 'Divers'")

    con.execute("""
        CREATE TABLE IF NOT EXISTS announcements (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            message TEXT NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT DEFAULT CURRENT_TIMESTAMP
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
    con.execute("""
        INSERT OR IGNORE INTO settings(name,value)
        VALUES ('theme_color','#68baff')
    """)

    admin_name = os.environ.get("NEXUS_ADMIN_USER", "flo").strip()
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
html{min-height:100%}
body{
 margin:0;background:#050914;color:#eafaff;
 font-family:Arial,sans-serif;
}
.app-shell{display:flex;min-height:100vh}
.sidebar{
 width:245px;flex:0 0 245px;min-height:100vh;padding:22px 15px;
 background:linear-gradient(180deg,#081526 0%,#050b15 100%);
 border-right:1px solid #087c91;box-shadow:8px 0 30px #00dfff0b;
 display:flex;flex-direction:column;position:sticky;top:0;height:100vh
}
.logo{font-size:27px;font-weight:bold;letter-spacing:5px;text-align:center;color:#00eaff;text-shadow:0 0 15px #00dfff66}
.sidebar-tag{text-align:center;letter-spacing:2px;font-size:9px;margin:8px 0 25px}
.sidebar-user{font-size:12px;color:#8baabd;padding:12px;border:1px solid #16445a;border-radius:8px;background:#07101d;margin-bottom:18px;overflow-wrap:anywhere}
.sidebar-user b{color:#eafaff}.sidebar-user span{color:#00eaff;font-size:10px;letter-spacing:1px}
.side-nav{display:flex;flex-direction:column;gap:5px}
.side-nav a{display:block;padding:12px 11px;border:1px solid transparent;border-radius:7px;color:#9eb8ca;text-decoration:none;font-size:13px;transition:.2s}
.side-nav a:hover,.side-nav a:focus{color:#00eaff;background:#102b3b;border-color:#087c91;box-shadow:0 0 16px #00bcd422;outline:none}
.sidebar-status{margin-top:auto;padding:16px 5px 4px;color:#57ffc2;font-size:10px;letter-spacing:2px}
.pulse-dot{display:inline-block;width:7px;height:7px;border-radius:50%;background:#57ffc2;box-shadow:0 0 10px #57ffc2;margin-right:7px;animation:pulse 1.8s infinite}
@keyframes pulse{50%{opacity:.35;box-shadow:0 0 2px #57ffc2}}
.workspace{min-width:0;flex:1;display:flex;flex-direction:column}
header{background:#091526;border-bottom:1px solid #087c91;padding:18px 25px;display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}
.header-title{font-size:17px;font-weight:bold;letter-spacing:3px;color:#00eaff;margin-top:4px}
.header-version{font-size:11px;color:#8baabd;letter-spacing:2px}
nav{display:flex;gap:7px;flex-wrap:wrap;padding:15px;background:#08111e}
button,a.btn{
 background:#073346;color:#00eaff;border:1px solid #087c91;
 padding:10px 14px;border-radius:7px;text-decoration:none;
 cursor:pointer;display:inline-block;margin:3px
}
button:hover,a.btn:hover{background:#10516a}
main{width:100%;max-width:1500px;margin:0 auto;padding:24px;flex:1}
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
footer{text-align:center;padding:22px;color:#56788c;font-size:12px}
:root{--nx-blue:#36a7ff;--nx-violet:#a66bff;--nx-glow:#4b7dff}
body{background:radial-gradient(ellipse at 75% 5%,#1b1640 0%,#080d20 42%,#050914 100%)}
.sidebar{border-right-color:#5540a5;box-shadow:8px 0 34px #673bff18}
.logo,.header-title,h1{color:#68baff;text-shadow:0 0 14px #4c9dff55}
h2{color:#b18aff}
header{border-bottom-color:#5942a5;background:linear-gradient(100deg,#0a1830,#17102e)}
.card{border-color:#344b83;box-shadow:0 0 22px #603cff12,inset 0 0 18px #3a6fff08}
button,a.btn{background:linear-gradient(110deg,#123b68,#35205f);border-color:#5574d7;color:#e3eaff}
button:hover,a.btn:hover{background:linear-gradient(110deg,#1d5b91,#56328b);box-shadow:0 0 16px #806bff55}
input,textarea,select{border-color:#5364b0}
.side-nav a:hover,.side-nav a:focus{color:#d6c6ff;background:#211b42;border-color:#7656c7;box-shadow:0 0 16px #7656c733}
.pulse-dot{background:#9e7bff;box-shadow:0 0 10px #9e7bff}
.panel-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:13px}
.panel-tile{position:relative;overflow:hidden;min-height:145px;background:linear-gradient(145deg,#102644,#21153d);border:1px solid #5364b0;border-radius:13px;padding:18px;box-shadow:0 0 20px #4b7dff12}
.panel-tile:after{content:"";position:absolute;inset:auto -25% -70% 20%;height:130px;background:#8a5cff22;filter:blur(30px);pointer-events:none}
.panel-tile strong{display:block;font-size:25px;color:#c5b2ff;margin:8px 0}
.panel-actions{display:flex;flex-wrap:wrap;gap:8px;margin-top:12px}
.panel-actions button{margin:0}
.monitor-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px}
.monitor-value{font-size:34px;font-weight:bold;color:#9ccaff;text-shadow:0 0 15px #4b9fff55}
.meter{height:10px;background:#111a35;border:1px solid #3b4e89;border-radius:20px;overflow:hidden;margin:10px 0}
.meter span{display:block;height:100%;width:0;background:linear-gradient(90deg,#35aaff,#a66bff);transition:width .35s}
.monitor-actions{display:flex;flex-wrap:wrap;gap:8px}
.monitor-actions button{margin:0}
.snippet-card{max-width:900px;margin:12px 0;padding:14px}
.snippet-code{max-height:230px;min-height:45px;overflow:auto;white-space:pre;overflow-wrap:normal;font-size:12px;line-height:1.45;margin:8px 0}
body:not(.admin-mode) .snippet-code{user-select:none;-webkit-user-select:none}
body.admin-mode .snippet-code{user-select:text;-webkit-user-select:text}
.notice{padding:12px 14px;border:1px solid #a66bff;border-radius:8px;background:#24183d;color:#e7dcff;margin:12px 0}
.tool-panel textarea{min-height:170px}
.timer-display{font-size:32px;font-weight:bold;letter-spacing:2px;color:#bda8ff;font-variant-numeric:tabular-nums}
@keyframes panelPulse{50%{box-shadow:0 0 28px #8d5cff40}}
.panel-live{animation:panelPulse 3s ease-in-out infinite}
@media(max-width:850px){
 .app-shell{display:block}
 .sidebar{position:relative;width:100%;height:auto;min-height:0;max-height:none;overflow:visible;border-right:0;border-bottom:1px solid #087c91}
 .side-nav{display:grid;grid-template-columns:repeat(2,minmax(0,1fr))}
 .sidebar-status{margin-top:14px}
 main{padding:16px}
}
@media(max-width:480px){
 .side-nav{grid-template-columns:1fr 1fr}
 .side-nav a{font-size:12px;padding:10px 7px}
 header{padding:14px}
 main{padding:10px}
}

/* NEXUS 3.0 // HOLOGRAPHIC INTERFACE */
html{scroll-behavior:smooth;scrollbar-color:#7656d9 #080b20;scrollbar-width:thin}
body{background:radial-gradient(ellipse at 75% 4%,#17123b 0%,#090b22 48%,#030617 100%);overflow-x:hidden}
.sidebar{overflow-y:auto;overscroll-behavior:contain;scrollbar-width:thin;scrollbar-color:#6550b8 #080d20}
.side-nav{flex-shrink:0}
.sidebar-status{flex-shrink:0}
.side-nav a{position:relative;overflow:hidden}
.side-nav a:before{content:"";position:absolute;left:0;top:15%;height:70%;width:2px;background:#28dfff;box-shadow:0 0 10px #28dfff;transform:scaleY(0);transition:transform .2s}
.side-nav a:hover:before,.side-nav a:focus:before{transform:scaleY(1)}
.panel-hero{position:relative;display:grid;grid-template-columns:minmax(0,1.3fr) minmax(260px,.9fr);gap:18px;align-items:stretch;margin:15px 0 20px}
.panel-frame{position:relative;overflow:hidden;border:1px solid #5145a7;border-radius:16px;background:linear-gradient(135deg,#101638eF,#17113beF);box-shadow:inset 0 0 35px #4933a322,0 0 28px #315dff17;padding:20px}
.panel-frame:before{content:"";position:absolute;inset:0;pointer-events:none;background:linear-gradient(115deg,transparent 35%,#38dfff0b 50%,transparent 65%);transform:translateX(-100%);animation:panelSweep 7s linear infinite}
@keyframes panelSweep{to{transform:translateX(100%)}}
.panel-kicker{font-size:10px;letter-spacing:3px;color:#36dfff;text-transform:uppercase}
.panel-loading{font-size:clamp(34px,5vw,58px);font-weight:300;color:#38cfff;text-shadow:0 0 18px #25bfff88;margin:14px 0 2px}
.panel-progress{height:9px;border:1px solid #5946b7;border-radius:20px;background:#090e2b;overflow:hidden;margin:12px 0 8px}
.panel-progress span{display:block;width:90%;height:100%;background:linear-gradient(90deg,#20c9ff,#8d5cff);box-shadow:0 0 16px #36cfff;animation:progressPulse 2.4s ease-in-out infinite alternate}
@keyframes progressPulse{to{width:98%;filter:brightness(1.5)}}
.panel-gauge-wrap{display:grid;place-items:center;min-height:245px}
.panel-gauge{width:min(245px,70vw);aspect-ratio:1;border-radius:50%;display:grid;place-items:center;position:relative;background:repeating-conic-gradient(from 0deg,#37dfff 0deg 1.4deg,transparent 1.4deg 8deg);mask:radial-gradient(circle,transparent 58%,#000 59%);animation:gaugeSpin 28s linear infinite}
.panel-gauge:before{content:"";position:absolute;inset:12%;border:2px dashed #6d68d8;border-radius:50%;box-shadow:0 0 20px #28cfff44}
.panel-gauge-core{position:absolute;width:105px;height:105px;border-radius:50%;background:radial-gradient(circle,#36eaff 0%,#1475b7 35%,#11133b 72%);box-shadow:0 0 25px #21cfff,0 0 60px #7c4dff55;animation:corePulse 2.5s ease-in-out infinite}
@keyframes gaugeSpin{to{transform:rotate(360deg)}}
@keyframes corePulse{50%{transform:scale(.88);filter:brightness(1.35)}}
.panel-metrics{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px;margin-top:12px}
.panel-metric{border:1px solid #3c4594;border-radius:12px;background:#101536;padding:12px;min-width:0}
.panel-metric strong{display:block;font-size:23px;color:#40dfff;margin:7px 0}
.panel-bars{display:flex;align-items:end;gap:8px;height:110px;padding:8px 4px 0}
.panel-bars i{display:block;flex:1;min-width:8px;border:1px solid #2fcfff;background:linear-gradient(180deg,#2bdcff,#5545bf);box-shadow:0 0 12px #2dcfff44;border-radius:4px 4px 0 0;animation:barDance 2s ease-in-out infinite alternate}
.panel-bars i:nth-child(2n){animation-delay:.4s}.panel-bars i:nth-child(3n){animation-delay:.8s}
@keyframes barDance{to{height:var(--bar-low)!important;filter:hue-rotate(35deg)}}
.panel-map{min-height:180px;display:grid;place-items:center;position:relative;overflow:hidden}
.panel-map svg{width:min(100%,360px);height:auto;filter:drop-shadow(0 0 10px #24cfff66)}
.panel-map .orbit{position:absolute;width:150px;height:150px;border:1px solid #27dfff66;border-radius:50%;animation:orbit 8s linear infinite}
@keyframes orbit{to{transform:rotate(360deg) scaleX(.55)}}
.panel-console{font-family:Consolas,monospace;font-size:12px;color:#82dfff;line-height:1.8;min-height:76px}
.panel-actions{position:relative;z-index:2}
.panel-actions a,.panel-actions button{margin:0}
.page-lift{position:fixed;right:17px;bottom:18px;z-index:9999;display:flex;flex-direction:column;gap:7px}
.page-lift button{width:39px;height:39px;padding:0;margin:0;border-radius:10px;background:#17133dE8;border:1px solid #7662e8;color:#54eaff;font-size:19px;box-shadow:0 0 17px #5949c955;backdrop-filter:blur(8px)}
.page-lift button:hover{transform:translateY(-2px);box-shadow:0 0 22px #36dfff99}
@media(max-width:850px){.panel-hero{grid-template-columns:1fr}.panel-gauge-wrap{min-height:210px}}
@media(max-width:480px){.panel-metrics{grid-template-columns:1fr 1fr}.panel-frame{padding:14px}.page-lift{right:9px;bottom:10px}}

/* LOGO NEXUS + DECORATIONS DE NOEL */
.logo{display:flex;align-items:center;justify-content:center;gap:9px;letter-spacing:4px}
.logo-mark{width:34px;height:34px;display:grid;place-items:center;border:1px solid #6b8cff;border-radius:10px;background:linear-gradient(145deg,#153f70,#38205f);color:#eafaff;font-size:23px;box-shadow:0 0 16px #36cfff66, inset 0 0 12px #a66bff44}
.logo-word{font-weight:900;color:#b9e8ff;text-shadow:0 0 13px #49baff99}
.holiday-garland{position:fixed;left:0;right:0;top:0;height:12px;z-index:9000;pointer-events:none;background:repeating-linear-gradient(105deg,transparent 0 28px,#1d8b55 29px 32px,transparent 33px 56px);opacity:.85}
.holiday-garland:after{content:"";position:absolute;left:0;right:0;top:7px;height:7px;background:radial-gradient(circle at 8px 3px,#ff5252 0 3px,transparent 4px),radial-gradient(circle at 38px 3px,#ffe66d 0 3px,transparent 4px),radial-gradient(circle at 68px 3px,#55eaff 0 3px,transparent 4px),radial-gradient(circle at 98px 3px,#c58aff 0 3px,transparent 4px);background-size:120px 8px;filter:drop-shadow(0 0 5px #fff)}
.snow-layer{position:fixed;inset:0;z-index:8000;pointer-events:none;overflow:hidden}
.snow-layer i{position:absolute;top:-20px;color:#eaf8ff;text-shadow:0 0 8px #8bdfff;font-style:normal;animation:snowFall linear infinite;opacity:.8}
.snow-layer i:nth-child(1){left:5%;animation-duration:12s}.snow-layer i:nth-child(2){left:16%;animation-duration:17s;animation-delay:2s}.snow-layer i:nth-child(3){left:29%;animation-duration:14s;animation-delay:5s}.snow-layer i:nth-child(4){left:43%;animation-duration:19s;animation-delay:1s}.snow-layer i:nth-child(5){left:57%;animation-duration:13s;animation-delay:4s}.snow-layer i:nth-child(6){left:71%;animation-duration:18s;animation-delay:3s}.snow-layer i:nth-child(7){left:84%;animation-duration:15s;animation-delay:6s}.snow-layer i:nth-child(8){left:95%;animation-duration:20s;animation-delay:2s}
@keyframes snowFall{0%{transform:translateY(-5vh) translateX(0) rotate(0);opacity:0}10%{opacity:.85}100%{transform:translateY(110vh) translateX(45px) rotate(360deg);opacity:.1}}
.holiday-tree{font-size:25px;filter:drop-shadow(0 0 8px #55ffb0);margin-right:8px}
body{--nx-user-accent:#68baff}
.header-title,h1,.logo-word{color:var(--nx-user-accent)}
.global-announcements{padding:12px 24px 0}
.global-announcement{border:1px solid #8a69e8;background:linear-gradient(110deg,#171b43,#24183d);border-radius:10px;padding:12px 15px;margin:8px 0;box-shadow:0 0 16px #7656d933}
.announcement-title{font-weight:bold;color:#d9c8ff;margin-bottom:5px}
.wallpaper-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:15px}
.wallpaper-card{overflow:hidden;border:1px solid #4659a1;border-radius:12px;background:#0b1728;padding:10px}
.wallpaper-card img{display:block;width:100%;height:190px;object-fit:cover;border-radius:8px}
.wallpaper-card h3{color:#c8b7ff;margin:10px 2px}
.wallpaper-filters{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
.wallpaper-filters input,.wallpaper-filters select{flex:1;min-width:180px}
.wallpaper-categories{display:flex;gap:8px;flex-wrap:wrap;margin-top:12px}
.announcement-form textarea{min-height:90px}
.logo-mark{position:relative}
@media(max-width:600px){.global-announcements{padding:10px 12px 0}}

"""

PAGE = """
<!doctype html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="csrf-token" content="{{ csrf_token() }}">
<link rel="icon" type="image/gif" href="{{ url_for('static', filename='nexus-favicon.gif') }}">
<link rel="alternate icon" type="image/svg+xml" href="{{ url_for('favicon') }}">
<title>NEXUS 26.1</title>
<style>""" + STYLE + """</style>
</head>
<body class="{{ 'admin-mode' if admin else '' }}" style="--nx-user-accent:{{ theme_color }}">
<div class="holiday-garland"></div><div class="snow-layer" aria-hidden="true"><i>❄</i><i>❅</i><i>❄</i><i>❅</i><i>❄</i><i>❅</i><i>❄</i><i>❅</i></div>
<div class="app-shell">
 <aside class="sidebar">
  <div class="logo"><span class="logo-mark">✦</span><span class="logo-word">NEXUS</span></div>
  <div class="small sidebar-tag">CONTROL CENTER // 26.1</div>
  <div class="sidebar-user">Connecté : <b>{{ user }}</b><br><span>{{ role }}</span></div>
  <nav class="side-nav">
   <a href="/">⌂ &nbsp; Dashboard</a>
   <a href="/panel">✧ &nbsp; Panel futuriste</a>
   {% if admin %}<a href="/terminal">⌘ &nbsp; Terminal</a>{% endif %}
   <a href="/monitor">▤ &nbsp; Moniteur CPU</a>
   <a href="/radar">◎ &nbsp; Radar</a>
   <a href="/network">⌁ &nbsp; Réseau</a>
   <a href="/tools">⚙ &nbsp; Outils</a>
   <a href="/bookmarks">★ &nbsp; Bookmarks</a>
   <a href="/code">⌨ &nbsp; NEXUS CODE</a>
   <a href="/soundboard">♫ &nbsp; Soundboard</a>
   <a href="/wallpapers">▧ &nbsp; Wallpapers</a>
   {% if admin %}<a href="/admin">⬡ &nbsp; Administration</a>{% endif %}
   <a href="/settings">☷ &nbsp; Paramètres</a>
   <a href="/logout">↪ &nbsp; Déconnexion</a>
  </nav>
  <div class="sidebar-status"><span class="pulse-dot"></span> SYSTEM ONLINE</div>
 </aside>
 <section class="workspace">
  <header><div><div class="small">NEXUS NETWORK // SECURE SESSION</div><div class="header-title">CYBER CONTROL SYSTEM</div></div><div class="header-version"><span class="holiday-tree">🎄</span> VERSION 26.1</div></header>
  {% if announcements %}
  <div class="global-announcements">
   {% for announcement in announcements %}
   <div class="global-announcement"><div class="announcement-title">📢 {{ announcement.title }}</div><div>{{ announcement.message }}</div><div class="small">Publié le {{ announcement.created_at }}</div></div>
   {% endfor %}
  </div>
  {% endif %}
  <main>{{ content|safe }}</main>
  <footer>NEXUS 26.1 · CYBER CONTROL SYSTEM</footer>
 </section>
</div>
<div class="page-lift" aria-label="Navigation dans la page"><button type="button" title="Remonter en haut" onclick="window.scrollTo({top:0,behavior:'smooth'})">⌃</button><button type="button" title="Descendre en bas" onclick="window.scrollTo({top:document.documentElement.scrollHeight,behavior:'smooth'})">⌄</button></div>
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
 <div class="logo"><span class="logo-mark">✦</span><span class="logo-word">NEXUS</span></div>
 <h2>{{ title }}</h2>
 {% if error %}<div class="notice">{{ error }}</div>{% endif %}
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
    con = connect()
    row = con.execute("SELECT value FROM settings WHERE name='theme_color'").fetchone()
    announcements = con.execute("SELECT id,title,message,created_at FROM announcements ORDER BY id DESC LIMIT 5").fetchall()
    con.close()
    theme_color = row["value"] if row else "#68baff"
    return render_template_string(
        PAGE,
        content=body,
        theme_color=theme_color,
        announcements=announcements,
        user=session.get("user", ""),
        role=(
            "ADMINISTRATEUR"
            if session.get("role") == "admin"
            else "UTILISATEUR"
        ),
        admin=session.get("role") == "admin"
    )


# ============================================================
# FAVICON NEXUS (logo de l'onglet navigateur)
# ============================================================

@app.route("/favicon.svg")
def favicon():
    svg = """<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'>
    <defs><linearGradient id='g' x1='0' y1='0' x2='1' y2='1'><stop stop-color='#25dfff'/><stop offset='1' stop-color='#9a5cff'/></linearGradient><filter id='glow'><feGaussianBlur stdDeviation='2.2' result='b'/><feMerge><feMergeNode in='b'/><feMergeNode in='SourceGraphic'/></feMerge></filter></defs>
    <rect x='3' y='3' width='58' height='58' rx='15' fill='#09152b' stroke='url(#g)' stroke-width='3'/>
    <path d='M17 47V17h7l16 19V17h7v30h-7L24 28v19z' fill='url(#g)' filter='url(#glow)'/>
    </svg>"""
    return Response(svg, mimetype="image/svg+xml", headers={"Cache-Control":"public, max-age=3600"})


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
                con.execute("DELETE FROM deleted_accounts WHERE username=?", (username,))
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
        deleted = con.execute(
            "SELECT username FROM deleted_accounts WHERE username=?",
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

        if deleted:
            error = "Ce compte a été supprimé par l'administrateur. Tu peux contacter l'administrateur si tu penses qu'il s'agit d'une erreur."
        else:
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
      <div class="logo"><span class="logo-mark">✦</span><span class="logo-word">NEXUS</span></div>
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
# PANEL FUTURISTE
# ============================================================

@app.route("/panel")
@login_required
def futuristic_panel():
    return page("""
    <div class="panel-kicker">NEXUS NETWORK // INTERFACE HOLOGRAPHIQUE 3.0</div>
    <h1>NEURAL CONTROL PANEL</h1>
    <p class="small">Centre de contrôle interactif · télémétrie du serveur en direct</p>

    <section class="panel-hero">
      <div class="panel-frame">
        <div class="panel-kicker">SYSTEM INITIALIZATION</div>
        <div class="panel-loading" id="panelLoad">90%</div>
        <div style="color:#42dfff;letter-spacing:2px">NEXUS CORE // LOADING</div>
        <div class="panel-progress"><span></span></div>
        <div class="panel-metrics">
          <div class="panel-metric"><span class="small">CPU</span><strong id="panelCpu">--%</strong><span class="small">Charge processeur</span></div>
          <div class="panel-metric"><span class="small">RAM</span><strong id="panelRam">--%</strong><span class="small">Mémoire vive</span></div>
          <div class="panel-metric"><span class="small">UPTIME</span><strong id="panelClock" style="font-size:18px">--:--:--</strong><span class="small">Heure locale</span></div>
        </div>
        <div class="panel-actions" style="margin-top:17px">
          <button type="button" onclick="panelRefresh()">⟳ Actualiser les mesures</button>
          <button type="button" onclick="panelScan()">◎ Lancer un scan</button>
          <button type="button" onclick="togglePanelGlow()">✧ Effet lumineux</button>
        </div>
        <p class="small" id="panelMessage" aria-live="polite">Initialisation du système…</p>
      </div>
      <div class="panel-frame panel-gauge-wrap">
        <div class="panel-kicker">REACTOR // CORE ENERGY</div>
        <div class="panel-gauge"></div><div class="panel-gauge-core"></div>
        <div style="text-align:center;position:absolute;bottom:18px"><strong style="font-size:19px;color:#47eaff" id="panelStatus">CONNECTING</strong><div class="small">État de la connexion</div></div>
      </div>
    </section>

    <section class="panel-hero">
      <div class="panel-frame">
        <div class="panel-kicker">GLOBAL NETWORK // MAP VIEW</div>
        <div class="panel-map">
          <div class="orbit"></div>
          <svg viewBox="0 0 360 190" role="img" aria-label="Globe réseau décoratif animé">
            <defs><radialGradient id="globeGlow"><stop stop-color="#27dfff" stop-opacity=".35"/><stop offset="1" stop-color="#152c75" stop-opacity=".05"/></radialGradient></defs>
            <circle cx="180" cy="95" r="78" fill="url(#globeGlow)" stroke="#2bdfff" stroke-width="1.5"/>
            <ellipse cx="180" cy="95" rx="36" ry="78" fill="none" stroke="#2bdfff" opacity=".8"/>
            <ellipse cx="180" cy="95" rx="62" ry="78" fill="none" stroke="#2bdfff" opacity=".55"/>
            <path d="M103 95H257M116 60H244M116 130H244M180 17V173" fill="none" stroke="#2bdfff" opacity=".55"/>
            <path d="M133 48l19-12 17 7 9 18-13 12-4 18-17 8-8-17-16-9zM194 92l23-9 19 14-8 22-18 17-11-18z" fill="#25bfe8" opacity=".8"/>
            <circle cx="143" cy="65" r="4" fill="#eaffff"><animate attributeName="r" values="3;7;3" dur="2s" repeatCount="indefinite"/></circle>
            <circle cx="225" cy="107" r="4" fill="#eaffff"><animate attributeName="r" values="3;7;3" dur="1.6s" repeatCount="indefinite"/></circle>
          </svg>
        </div>
        <div class="small">Nœuds visuels animés · représentation graphique du réseau</div>
      </div>
      <div class="panel-frame">
        <div class="panel-kicker">LIVE TELEMETRY // ACTIVITY</div>
        <h2>Analyse système</h2>
        <div class="panel-bars" aria-label="Animation graphique"><i style="height:48%;--bar-low:24%"></i><i style="height:72%;--bar-low:42%"></i><i style="height:55%;--bar-low:28%"></i><i style="height:90%;--bar-low:45%"></i><i style="height:64%;--bar-low:30%"></i><i style="height:80%;--bar-low:38%"></i><i style="height:43%;--bar-low:22%"></i><i style="height:70%;--bar-low:35%"></i></div>
        <div class="panel-console" id="panelConsole">&gt; NEXUS CORE READY<br>&gt; En attente des mesures…</div>
      </div>
    </section>

    <div class="panel-frame">
      <div class="panel-kicker">QUICK ACCESS // MODULES</div>
      <h2>Accès rapide</h2>
      <div class="panel-actions">
        <a class="btn" href="/monitor">Moniteur CPU</a><a class="btn" href="/network">NEXUS NETWORK</a><a class="btn" href="/radar">Radar</a><a class="btn" href="/tools">Outils</a><a class="btn" href="/bookmarks">Bookmarks</a><a class="btn" href="/code">NEXUS CODE</a><a class="btn" href="/soundboard">Soundboard</a>
        {% if admin %}<a class="btn" href="/terminal">Terminal CMD</a><a class="btn" href="/admin">Administration</a>{% endif %}
        <a class="btn" href="/logout">Déconnexion</a>
      </div>
    </div>
    <script>
    let panelGlow=true, panelScanCount=0;
    async function panelRefresh(){
      const status=document.getElementById('panelStatus');
      try{
        const r=await fetch('/api/stats',{cache:'no-store'}); if(!r.ok) throw new Error('HTTP '+r.status);
        const d=await r.json();
        document.getElementById('panelCpu').textContent=d.cpu===null?'N/D':Number(d.cpu).toFixed(1)+'%';
        document.getElementById('panelRam').textContent=d.ram===null?'N/D':Number(d.ram).toFixed(1)+'%';
        status.textContent='ONLINE'; status.style.color='#57ffc2';
        document.getElementById('panelLoad').textContent=d.psutil_available?'100%':'90%';
        document.getElementById('panelConsole').innerHTML='&gt; API serveur : OK<br>&gt; CPU : '+(d.cpu===null?'indisponible':Number(d.cpu).toFixed(1)+'%')+'<br>&gt; RAM : '+(d.ram===null?'indisponible':Number(d.ram).toFixed(1)+'%')+'<br>&gt; '+(d.psutil_available?'Télémétrie active':'Installer psutil pour les mesures');
        document.getElementById('panelMessage').textContent=d.psutil_available?'Mesures actualisées automatiquement.':'Serveur connecté. Installe psutil pour les mesures CPU/RAM.';
      }catch(e){status.textContent='OFFLINE';status.style.color='#ff7373';document.getElementById('panelMessage').textContent='Impossible de joindre le serveur de mesures.';}
    }
    function panelScan(){panelScanCount++;document.getElementById('panelMessage').textContent='Scan n°'+panelScanCount+' : vérification de la connexion…';panelRefresh();}
    function togglePanelGlow(){panelGlow=!panelGlow;document.querySelectorAll('.panel-frame').forEach(x=>{x.style.boxShadow=panelGlow?'inset 0 0 35px #4933a322,0 0 28px #315dff17':'none'});document.getElementById('panelMessage').textContent=panelGlow?'Effets lumineux activés.':'Effets lumineux réduits.';}
    function panelClock(){document.getElementById('panelClock').textContent=new Date().toLocaleTimeString('fr-FR');}
    panelClock();setInterval(panelClock,1000);panelRefresh();setInterval(panelRefresh,5000);
    </script>
    """)


# ============================================================
# TERMINAL SÉCURISÉ
# ============================================================

@app.route("/terminal")
@login_required
@admin_required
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
        "whoami", "hostname", "ipconfig", "systeminfo",
        "tasklist", "getmac", "ver", "dir",
        "python --version", "pip --version", "where python"
    ])


@app.route("/api/command", methods=["POST"])
@login_required
@admin_required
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
        "ver": ["cmd", "/c", "ver"],
        "dir": ["cmd", "/c", "dir"],
        "python --version": ["python", "--version"],
        "pip --version": ["python", "-m", "pip", "--version"],
        "where python": ["where", "python"]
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
    <h1>Moniteur système NEXUS</h1>
    <p class="small">Mesures en direct de l'ordinateur qui héberge NEXUS.</p>
    <div class="monitor-grid">
      <div class="card"><div class="small">UTILISATION CPU</div><div class="monitor-value" id="cpuValue">--%</div><div class="meter"><span id="cpuBar"></span></div></div>
      <div class="card"><div class="small">UTILISATION RAM</div><div class="monitor-value" id="ramValue">--%</div><div class="meter"><span id="ramBar"></span></div></div>
      <div class="card"><div class="small">ÉTAT DU SYSTÈME</div><div class="monitor-value" id="monitorState">SCAN</div><p class="small" id="monitorInfo">Initialisation du moniteur…</p></div>
    </div>
    <div class="card">
      <h2>Courbe de performance</h2>
      <div class="chart-wrap"><canvas id="monitorChart" width="900" height="180"></canvas></div>
      <div class="monitor-actions">
        <button type="button" id="pauseMonitor" onclick="toggleMonitor()">Mettre en pause</button>
        <button type="button" onclick="resetMonitor()">Réinitialiser le graphique</button>
        <button type="button" onclick="refreshMonitor()">Scanner maintenant</button>
        <label style="display:flex;align-items:center;gap:6px;margin-left:8px"><input id="monitorAlerts" type="checkbox" style="width:auto" checked> Alertes CPU élevées</label>
      </div>
      <p class="small" id="monitorUpdated">En attente des premières mesures.</p>
    </div>
    <script>
    let monitorRunning=true, monitorTimer=null, monitorSamples=[];
    const chart=document.getElementById('monitorChart');
    const ctx=chart.getContext('2d');
    function drawMonitor(){
      const w=chart.width,h=chart.height;ctx.clearRect(0,0,w,h);
      ctx.strokeStyle='#27365f';ctx.lineWidth=1;
      for(let y=0;y<=4;y++){const yy=10+y*(h-20)/4;ctx.beginPath();ctx.moveTo(0,yy);ctx.lineTo(w,yy);ctx.stroke();}
      if(monitorSamples.length<2)return;
      ctx.beginPath();monitorSamples.forEach((v,i)=>{const x=i*(w-20)/Math.max(1,monitorSamples.length-1)+10;const y=h-10-(v*(h-20)/100);if(i===0)ctx.moveTo(x,y);else ctx.lineTo(x,y);});
      ctx.strokeStyle='#a78bfa';ctx.lineWidth=3;ctx.shadowColor='#7c5cff';ctx.shadowBlur=10;ctx.stroke();ctx.shadowBlur=0;
    }
    function resetMonitor(){monitorSamples=[];drawMonitor();}
    function toggleMonitor(){monitorRunning=!monitorRunning;document.getElementById('pauseMonitor').textContent=monitorRunning?'Mettre en pause':'Reprendre';if(monitorRunning)refreshMonitor();}
    async function refreshMonitor(){
      try{
        const response=await fetch('/api/stats',{cache:'no-store'});const d=await response.json();
        if(!d.psutil_available){document.getElementById('monitorState').textContent='PSUTIL';document.getElementById('monitorInfo').textContent='Installe psutil sur le PC serveur : python -m pip install psutil';return;}
        const cpu=Number(d.cpu),ram=Number(d.ram);
        document.getElementById('cpuValue').textContent=cpu.toFixed(1)+'%';document.getElementById('ramValue').textContent=ram.toFixed(1)+'%';
        document.getElementById('cpuBar').style.width=cpu+'%';document.getElementById('ramBar').style.width=ram+'%';
        document.getElementById('monitorState').textContent=cpu>=90?'CHARGE':'ACTIF';document.getElementById('monitorInfo').textContent='CPU et mémoire mesurés sur le serveur.';
        monitorSamples.push(cpu);if(monitorSamples.length>50)monitorSamples.shift();drawMonitor();
        document.getElementById('monitorUpdated').textContent='Dernière mesure : '+new Date().toLocaleTimeString('fr-FR');
        if(cpu>=90&&document.getElementById('monitorAlerts').checked)document.getElementById('monitorInfo').textContent='Alerte : utilisation CPU élevée.';
      }catch(e){document.getElementById('monitorState').textContent='ERREUR';document.getElementById('monitorInfo').textContent='Impossible de joindre /api/stats.';}
    }
    refreshMonitor();monitorTimer=setInterval(()=>{if(monitorRunning)refreshMonitor();},2500);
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
    <h1>Boîte à outils NEXUS</h1>
    <div class="grid">
      <div class="card"><h2>Calculatrice</h2><input id="calc" placeholder="Exemple : 25*4+10"><button onclick="calculate()">Calculer</button><p id="calcresult" class="good"></p></div>
      <div class="card"><h2>Générateur de mot de passe</h2><button onclick="password()">Générer</button><p id="passresult" class="good"></p><button onclick="copyPassword()">Copier</button></div>
      <div class="card"><h2>Horloge</h2><div class="number" id="clock"></div></div>
    </div>
    <div class="card tool-panel"><h2>Bloc-notes</h2><p class="small">Le texte est sauvegardé automatiquement dans ce navigateur.</p><textarea id="nexusNotes" placeholder="Écris tes notes ici…"></textarea><button onclick="saveNotes()">Enregistrer</button><button onclick="clearNotes()">Effacer</button><span id="notesStatus" class="small"></span></div>
    <div class="card"><h2>Tables de multiplication</h2><div class="grid"><div><label for="tableNumber">Choisir une table</label><select id="tableNumber" onchange="showTable()">{% for n in range(1,13) %}<option value="{{ n }}">Table de {{ n }}</option>{% endfor %}</select></div></div><div id="tableOutput" class="grid"></div></div>
    <div class="grid">
      <div class="card"><h2>Chronomètre</h2><div class="timer-display" id="stopwatchDisplay">00:00.0</div><button onclick="startStopwatch()">Démarrer</button><button onclick="pauseStopwatch()">Pause</button><button onclick="resetStopwatch()">Réinitialiser</button></div>
      <div class="card"><h2>Minuteur</h2><label>Durée en minutes</label><input id="timerMinutes" type="number" min="0" max="999" value="1"><label>Secondes</label><input id="timerSeconds" type="number" min="0" max="59" value="0"><div class="timer-display" id="timerDisplay">01:00</div><button onclick="startTimer()">Lancer</button><button onclick="pauseTimer()">Pause</button><button onclick="resetTimer()">Réinitialiser</button></div>
      <div class="card"><h2>Alarme</h2><label>Heure de l'alarme</label><input id="alarmTime" type="time"><button onclick="setAlarm()">Activer l'alarme</button><button onclick="stopAlarm()">Désactiver</button><p id="alarmStatus" class="small">Alarme désactivée.</p></div>
    </div>
    <script>
    async function calculate(){const r=await nexusPost('/api/calculate',{expression:document.getElementById('calc').value});const d=await r.json();document.getElementById('calcresult').textContent=d.ok?d.result:d.error;}
    function password(){const chars='ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%';const a=new Uint32Array(20);crypto.getRandomValues(a);let p='';for(let i=0;i<18;i++)p+=chars[a[i]%chars.length];document.getElementById('passresult').textContent=p;}
    function copyPassword(){const p=document.getElementById('passresult').textContent;if(p)navigator.clipboard.writeText(p).catch(()=>{});}
    function tick(){document.getElementById('clock').textContent=new Date().toLocaleString('fr-FR');}tick();setInterval(tick,1000);
    const notes=document.getElementById('nexusNotes');notes.value=localStorage.getItem('nexus_notes')||'';
    function saveNotes(){localStorage.setItem('nexus_notes',notes.value);document.getElementById('notesStatus').textContent='Notes enregistrées.';}
    function clearNotes(){if(confirm('Effacer toutes les notes ?')){notes.value='';saveNotes();}}
    function showTable(){const n=Number(document.getElementById('tableNumber').value);document.getElementById('tableOutput').innerHTML=Array.from({length:12},(_,i)=>`<div class="card">${n} × ${i+1} = <b>${n*(i+1)}</b></div>`).join('');}showTable();
    let swStart=0,swElapsed=0,swTick=null;function fmt(ms){let t=Math.floor(ms/100),d=t%10;t=Math.floor(t/10);let sec=t%60,min=Math.floor(t/60);return String(min).padStart(2,'0')+':'+String(sec).padStart(2,'0')+'.'+d;}
    function updateSw(){document.getElementById('stopwatchDisplay').textContent=fmt(swElapsed+(swTick?Date.now()-swStart:0));}
    function startStopwatch(){if(!swTick){swStart=Date.now();swTick=setInterval(updateSw,50);}}function pauseStopwatch(){if(swTick){swElapsed+=Date.now()-swStart;clearInterval(swTick);swTick=null;updateSw();}}function resetStopwatch(){pauseStopwatch();swElapsed=0;updateSw();}
    let timerEnd=0,timerRemain=0,timerTick=null;function fmtTimer(sec){return String(Math.floor(sec/60)).padStart(2,'0')+':'+String(sec%60).padStart(2,'0');}
    function updateTimer(){timerRemain=Math.max(0,Math.ceil((timerEnd-Date.now())/1000));document.getElementById('timerDisplay').textContent=fmtTimer(timerRemain);if(timerRemain<=0){pauseTimer();beep();alert('Le minuteur est terminé !');}}
    function startTimer(){if(timerTick)return;if(timerRemain<=0)timerRemain=Math.max(0,Number(document.getElementById('timerMinutes').value||0)*60+Number(document.getElementById('timerSeconds').value||0));if(timerRemain<=0)return;timerEnd=Date.now()+timerRemain*1000;timerTick=setInterval(updateTimer,250);updateTimer();}
    function pauseTimer(){if(timerTick){clearInterval(timerTick);timerTick=null;timerRemain=Math.max(0,Math.ceil((timerEnd-Date.now())/1000));document.getElementById('timerDisplay').textContent=fmtTimer(timerRemain);}}
    function resetTimer(){pauseTimer();timerRemain=Math.max(0,Number(document.getElementById('timerMinutes').value||0)*60+Number(document.getElementById('timerSeconds').value||0));document.getElementById('timerDisplay').textContent=fmtTimer(timerRemain);}
    let alarmTick=null,alarmTarget='';function setAlarm(){const value=document.getElementById('alarmTime').value;if(!value){alert('Choisis une heure.');return;}alarmTarget=value;if(alarmTick)clearInterval(alarmTick);document.getElementById('alarmStatus').textContent='Alarme activée pour '+value+'. Garde cette page ouverte.';alarmTick=setInterval(()=>{const now=new Date();const current=String(now.getHours()).padStart(2,'0')+':'+String(now.getMinutes()).padStart(2,'0');if(current===alarmTarget){stopAlarm();beep();alert('⏰ C’est l’heure !');}},1000);}
    function stopAlarm(){if(alarmTick)clearInterval(alarmTick);alarmTick=null;document.getElementById('alarmStatus').textContent='Alarme désactivée.';}
    function beep(){try{const C=window.AudioContext||window.webkitAudioContext;if(!C)return;const c=new C(),o=c.createOscillator(),g=c.createGain();o.connect(g);g.connect(c.destination);o.frequency.value=880;g.gain.value=.12;o.start();setTimeout(()=>{o.stop();c.close();},650);}catch(e){}}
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
    <script>
    function copySnippet(button){
      const card=button.closest('.snippet-card');
      const code=card.querySelector('.snippet-code').textContent;
      if(navigator.clipboard && window.isSecureContext){
        navigator.clipboard.writeText(code).then(
          ()=>{button.textContent="Copié !";setTimeout(()=>button.textContent="Copier le code",1600)},
          ()=>{button.textContent="Copie impossible"}
        );
      }else{
        const area=document.createElement("textarea");
        area.value=code;document.body.appendChild(area);area.select();
        try{document.execCommand("copy");button.textContent="Copié !"}
        catch(e){button.textContent="Copie impossible"}
        area.remove();setTimeout(()=>button.textContent="Copier le code",1600);
      }
    }
    </script>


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
    <div class="card snippet-card">
      <h2>{{ item.title }}</h2>
      <p class="small">{{ item.language }}</p>
      <button type="button" onclick="copySnippet(this)">Copier le code</button>
      <pre class="snippet-code">{{ item.code }}</pre>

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
# WALLPAPERS NEXUS
# ============================================================

ALLOWED_WALLPAPER_EXTENSIONS = {"png", "jpg", "jpeg", "webp", "gif"}
WALLPAPER_CATEGORIES = ["Anime", "Marvel", "CS2", "GTA", "Minecraft", "Espace", "Futuriste", "Divers"]

@app.route("/uploads/wallpapers/<path:filename>")
@login_required
def wallpaper_file(filename):
    return send_from_directory(WALLPAPER_DIR, filename, as_attachment=False)

@app.route("/wallpapers", methods=["GET", "POST"])
@login_required
def wallpapers():
    notice = ""
    con = connect()
    is_admin = session.get("role") == "admin"
    selected_category = request.args.get("category", "").strip()
    search_text = request.args.get("q", "").strip()[:80]
    if selected_category not in WALLPAPER_CATEGORIES:
        selected_category = ""

    if request.method == "POST":
        if not is_admin:
            abort(403)
        action = request.form.get("action", "add")
        if action == "add":
            title = request.form.get("title", "").strip()[:80]
            category = request.form.get("category", "Divers").strip()
            if category not in WALLPAPER_CATEGORIES:
                category = "Divers"
            upload = request.files.get("wallpaper")
            if not title or not upload or not upload.filename:
                notice = "Indique un titre et choisis une image."
            else:
                original = secure_filename(upload.filename)
                ext = original.rsplit(".", 1)[-1].lower() if "." in original else ""
                if ext not in ALLOWED_WALLPAPER_EXTENSIONS:
                    notice = "Format refusé. Utilise PNG, JPG, WEBP ou GIF."
                else:
                    stored = secrets.token_hex(16) + "." + ext
                    upload.save(WALLPAPER_DIR / stored)
                    con.execute("INSERT INTO wallpapers(title,filename,category) VALUES (?,?,?)", (title, stored, category))
                    con.commit()
                    notice = "Wallpaper ajouté avec succès !"
        elif action == "delete":
            wallpaper_id = request.form.get("wallpaper_id", type=int)
            item = con.execute("SELECT filename FROM wallpapers WHERE id=?", (wallpaper_id,)).fetchone()
            if item:
                try:
                    (WALLPAPER_DIR / item["filename"]).unlink(missing_ok=True)
                except OSError:
                    pass
                con.execute("DELETE FROM wallpapers WHERE id=?", (wallpaper_id,))
                con.commit()
                notice = "Wallpaper supprimé."

    where = []
    params = []
    if selected_category:
        where.append("category=?")
        params.append(selected_category)
    if search_text:
        where.append("title LIKE ?")
        params.append(f"%{search_text}%")
    sql = "SELECT id,title,filename,category,created_at FROM wallpapers"
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY id DESC"
    items = con.execute(sql, params).fetchall()
    con.close()
    return page("""
    <h1>▧ NEXUS WALLPAPERS</h1>
    <p class="small">Galerie de fonds d'écran partagée avec les membres de NEXUS.</p>
    {% if notice %}<div class="notice">{{ notice }}</div>{% endif %}
    {% if admin %}<div class="card"><h2>＋ Ajouter un wallpaper</h2>
      <form method="post" enctype="multipart/form-data">
       <input type="hidden" name="csrf" value="{{ csrf_token() }}"><input type="hidden" name="action" value="add">
       <label>Nom du fond d'écran</label><input name="title" maxlength="80" required placeholder="Ex : NEXUS Galaxy">
       <label>Catégorie</label><select name="category" required>{% for category in categories %}<option value="{{ category }}">{{ category }}</option>{% endfor %}</select>
       <label>Image</label><input type="file" name="wallpaper" accept="image/png,image/jpeg,image/webp,image/gif" required>
       <p class="small">PNG, JPG, WEBP ou GIF · taille maximale 20 Mo.</p><button>⬆ Publier le wallpaper</button>
      </form></div>{% endif %}
    <div class="card"><h2>Rechercher et filtrer</h2>
      <form method="get" class="wallpaper-filters">
       <input name="q" value="{{ search_text }}" placeholder="Rechercher un wallpaper...">
       <select name="category"><option value="">Toutes les catégories</option>{% for category in categories %}<option value="{{ category }}" {% if selected_category == category %}selected{% endif %}>{{ category }}</option>{% endfor %}</select>
       <button type="submit">Filtrer</button><a class="btn" href="/wallpapers">Réinitialiser</a>
      </form>
      <div class="wallpaper-categories">{% for category in categories %}<a class="btn" href="{{ url_for('wallpapers', category=category) }}">{{ category }}</a>{% endfor %}</div>
    </div>
    <div class="wallpaper-grid">{% for item in items %}
      <div class="wallpaper-card"><a href="{{ url_for('wallpaper_file', filename=item.filename) }}" target="_blank"><img src="{{ url_for('wallpaper_file', filename=item.filename) }}" alt="{{ item.title }}" loading="lazy"></a>
      <h3>{{ item.title }}</h3><p class="small">{{ item.category }} · {{ item.created_at }}</p>
      <a class="btn" href="{{ url_for('wallpaper_file', filename=item.filename) }}" download>Télécharger</a>
      {% if admin %}<form method="post" onsubmit="return confirm('Supprimer ce wallpaper ?')"><input type="hidden" name="csrf" value="{{ csrf_token() }}"><input type="hidden" name="action" value="delete"><input type="hidden" name="wallpaper_id" value="{{ item.id }}"><button>Supprimer</button></form>{% endif %}</div>
    {% else %}<div class="card"><p>Aucun wallpaper trouvé dans cette sélection.</p></div>{% endfor %}</div>
    """, items=items, admin=is_admin, notice=notice, categories=WALLPAPER_CATEGORIES, selected_category=selected_category, search_text=search_text)


# ============================================================
# NEXUS SOUNDBOARD
# ============================================================

ALLOWED_SOUND_EXTENSIONS = {"mp3", "wav", "ogg", "oga", "m4a", "aac", "webm"}
SOUND_COLORS = {"blue": "#2878ff", "cyan": "#00d9ff", "violet": "#8b5cf6", "pink": "#ff4fa3", "orange": "#ff8a24", "green": "#20c878", "red": "#ff3b4e", "yellow": "#ffd52a", "turquoise": "#18d6c5", "white": "#e8f1ff"}

@app.route("/uploads/sounds/<path:filename>")
@login_required
def sound_file(filename):
    # Les fichiers audio sont servis uniquement aux utilisateurs connectés.
    return send_from_directory(SOUND_DIR, filename, as_attachment=False)

@app.route("/soundboard", methods=["GET", "POST"])
@login_required
def soundboard():
    con = connect()
    notice = ""
    is_admin = session.get("role") == "admin"

    if request.method == "POST":
        if not is_admin:
            abort(403)
        action = request.form.get("action", "add")
        if action == "add":
            title = request.form.get("title", "").strip()[:60]
            upload = request.files.get("sound")
            color_key = request.form.get("color", "blue")
            if not title or not upload or not upload.filename:
                notice = "Ajoute un nom et un fichier audio."
            else:
                original = secure_filename(upload.filename)
                ext = original.rsplit(".", 1)[-1].lower() if "." in original else ""
                if ext not in ALLOWED_SOUND_EXTENSIONS:
                    notice = "Format refusé. Utilise MP3, WAV, OGG, M4A, AAC ou WEBM."
                else:
                    stored = secrets.token_hex(12) + "." + ext
                    upload.save(SOUND_DIR / stored)
                    con.execute(
                        "INSERT INTO sounds(title,filename,color) VALUES (?,?,?)",
                        (title, stored, SOUND_COLORS.get(color_key, SOUND_COLORS["blue"]))
                    )
                    con.commit()
                    notice = "Son ajouté au Soundboard !"
        elif action == "color":
            sound_id = request.form.get("sound_id", type=int)
            color = request.form.get("custom_color", "#2878ff")
            if not re.fullmatch(r"#[0-9a-fA-F]{6}", color):
                notice = "Couleur invalide."
            else:
                cur = con.execute("UPDATE sounds SET color=? WHERE id=?", (color, sound_id))
                con.commit()
                notice = "Couleur du bouton mise à jour." if cur.rowcount else "Son introuvable."
        elif action == "delete":
            sound_id = request.form.get("sound_id", type=int)
            item = con.execute("SELECT filename FROM sounds WHERE id=?", (sound_id,)).fetchone()
            if item:
                con.execute("DELETE FROM sounds WHERE id=?", (sound_id,))
                con.commit()
                try:
                    (SOUND_DIR / item["filename"]).unlink(missing_ok=True)
                except OSError:
                    pass
                notice = "Son supprimé."

    sounds = con.execute("SELECT id,title,filename,color FROM sounds ORDER BY id DESC").fetchall()
    con.close()
    return page(r"""
    <style>
      .sound-palette{display:grid;grid-template-columns:repeat(auto-fit,minmax(110px,1fr));gap:8px;margin:8px 0 14px}.sound-palette label{display:flex;align-items:center;gap:5px;padding:7px;border:1px solid #ffffff22;border-radius:8px;cursor:pointer}
      .sound-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(145px,1fr));gap:20px;margin-top:22px}
      .sound-tile{min-height:190px;border:1px solid color-mix(in srgb,var(--sound-color) 75%,white);border-radius:18px;background:radial-gradient(circle at 50% 35%,color-mix(in srgb,var(--sound-color) 22%,#111b3a),#080d20 72%);box-shadow:0 0 20px color-mix(in srgb,var(--sound-color) 32%,transparent),inset 0 0 18px #ffffff0a;padding:14px 10px;display:flex;flex-direction:column;justify-content:center;align-items:center;text-align:center;position:relative;overflow:hidden;transition:transform .2s,box-shadow .2s}
      .sound-tile:hover{transform:translateY(-4px);box-shadow:0 0 28px color-mix(in srgb,var(--sound-color) 55%,transparent)}
      .sound-tile:before{content:'';position:absolute;width:120px;height:120px;top:2px;left:calc(50% - 60px);border-radius:50%;background:var(--sound-color);filter:blur(40px);opacity:.24;pointer-events:none}
      .sound-play{width:112px;height:112px;min-height:112px;flex:0 0 112px;border:5px solid #e8f1ff;background:radial-gradient(circle at 35% 28%,color-mix(in srgb,var(--sound-color) 65%,white),var(--sound-color) 58%,color-mix(in srgb,var(--sound-color) 65%,black));border-radius:50%;display:flex;align-items:center;justify-content:center;color:white;font-size:48px;line-height:1;text-shadow:0 2px 8px #0009;box-shadow:0 0 0 4px #ffffff22,0 0 22px var(--sound-color),inset 0 3px 8px #ffffff66;margin:0;padding:0;cursor:pointer;transition:transform .15s,filter .15s}
      .sound-play:hover{filter:brightness(1.16)}.sound-play:active{transform:scale(.91)}
      .sound-name{margin:12px 0 0;overflow-wrap:anywhere;font-weight:700;max-width:100%;z-index:1}
      .sound-delete{font-size:11px;padding:6px 9px;margin-top:8px;z-index:1}
      .sound-color-form{display:flex;align-items:center;gap:6px;margin-top:8px;z-index:1}.sound-color-form input[type=color]{width:30px;height:26px;padding:2px;border:0;background:transparent;cursor:pointer}.sound-color-form button{font-size:10px;padding:5px 7px;margin:0}
      .sound-wave{display:inline-flex;gap:3px;height:15px;align-items:center;margin-bottom:8px;z-index:1}
      .sound-wave i{width:3px;height:5px;background:var(--sound-color);border-radius:4px}
      .sound-tile.playing .sound-wave i{animation:soundWave .45s ease-in-out infinite alternate}
      .sound-wave i:nth-child(2){animation-delay:.1s}.sound-wave i:nth-child(3){animation-delay:.2s}.sound-wave i:nth-child(4){animation-delay:.3s}
      @keyframes soundWave{to{height:15px;box-shadow:0 0 8px var(--sound-color)}}
      @media(max-width:520px){.sound-grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}.sound-tile{min-height:170px}.sound-play{width:96px;height:96px;min-height:96px;flex-basis:96px;font-size:42px}}
    </style>
    <h1>♫ NEXUS SOUNDBOARD</h1>
    <p class="small">Clique sur un bouton pour jouer son son, comme sur Myinstants.</p>
    {% if notice %}<div class="notice">{{ notice }}</div>{% endif %}
    <div class="card">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap">
        <div><h2>Lecteur audio</h2><p class="small" id="soundStatus" aria-live="polite">Prêt à jouer.</p></div>
        <button type="button" onclick="stopAllSounds()">■ Arrêter tous les sons</button>
      </div>
      {% if sounds %}<div class="sound-grid">
        {% for sound in sounds %}
        <div class="sound-tile" style="--sound-color:{{ sound.color }}" id="tile-{{ sound.id }}">
          <span class="sound-wave" aria-hidden="true"><i></i><i></i><i></i><i></i></span>
          <button class="sound-play" type="button" aria-label="Jouer {{ sound.title }}" title="Jouer {{ sound.title }}" onclick="playSound({{ sound.id }})">♫</button>
          <div class="sound-name">{{ sound.title }}</div>
          <audio id="audio-{{ sound.id }}" preload="none" src="{{ url_for('sound_file', filename=sound.filename) }}"></audio>
          {% if admin %}
          <form class="sound-color-form" method="post" title="Changer la couleur de ce bouton"><input type="hidden" name="csrf" value="{{ csrf_token() }}"><input type="hidden" name="action" value="color"><input type="hidden" name="sound_id" value="{{ sound.id }}"><input type="color" name="custom_color" value="{{ sound.color if sound.color and sound.color.startswith('#') else '#2878ff' }}" aria-label="Nouvelle couleur"><button type="submit">Couleur</button></form>
          <form method="post" onsubmit="return confirm('Supprimer ce son ?')"><input type="hidden" name="csrf" value="{{ csrf_token() }}"><input type="hidden" name="action" value="delete"><input type="hidden" name="sound_id" value="{{ sound.id }}"><button class="sound-delete" type="submit">✕ Supprimer</button></form>
          {% endif %}
        </div>
        {% endfor %}
      </div>{% else %}<p class="small">Aucun son pour le moment. L'administrateur peut ajouter les premiers sons ci-dessous.</p>{% endif %}
    </div>
    {% if admin %}
    <div class="card">
      <h2>＋ Ajouter un son</h2>
      <form method="post" enctype="multipart/form-data">
        <input type="hidden" name="csrf" value="{{ csrf_token() }}"><input type="hidden" name="action" value="add">
        <label>Nom du bouton</label><input name="title" maxlength="60" placeholder="Ex : Bruit de laser" required>
        <label>Fichier audio</label><input type="file" name="sound" accept="audio/*,.mp3,.wav,.ogg,.m4a,.aac,.webm" required>
        <label>Couleur du bouton (10 couleurs)</label><div class="sound-palette"><label><input type="radio" name="color" value="blue" checked> 🔵 Bleu</label><label><input type="radio" name="color" value="cyan"> 🩵 Cyan</label><label><input type="radio" name="color" value="violet"> 🟣 Violet</label><label><input type="radio" name="color" value="pink"> 🩷 Rose</label><label><input type="radio" name="color" value="orange"> 🟠 Orange</label><label><input type="radio" name="color" value="green"> 🟢 Vert</label><label><input type="radio" name="color" value="red"> 🔴 Rouge</label><label><input type="radio" name="color" value="yellow"> 🟡 Jaune</label><label><input type="radio" name="color" value="turquoise"> 🟦 Turquoise</label><label><input type="radio" name="color" value="white"> ⚪ Blanc</label></div>
        <p class="small">Formats acceptés : MP3, WAV, OGG, M4A, AAC, WEBM · 20 Mo maximum par envoi.</p>
        <button type="submit">⬆ Ajouter au Soundboard</button>
      </form>
    </div>
    {% endif %}
    <script>
    const soundIds={{ sounds|map(attribute='id')|list|tojson }};
    function playSound(id){
      const audio=document.getElementById('audio-'+id);if(!audio)return;
      audio.currentTime=0;
      document.querySelectorAll('.sound-tile').forEach(t=>t.classList.remove('playing'));
      document.getElementById('tile-'+id)?.classList.add('playing');
      document.getElementById('soundStatus').textContent='Lecture : '+document.querySelector('#tile-'+id+' .sound-name').textContent;
      audio.play().catch(()=>{document.getElementById('soundStatus').textContent='Lecture impossible : vérifie le format du fichier.';});
      audio.onended=()=>{document.getElementById('tile-'+id)?.classList.remove('playing');document.getElementById('soundStatus').textContent='Prêt à jouer.';};
    }
    function stopAllSounds(){soundIds.forEach(id=>{const a=document.getElementById('audio-'+id);if(a){a.pause();a.currentTime=0;}});document.querySelectorAll('.sound-tile').forEach(t=>t.classList.remove('playing'));document.getElementById('soundStatus').textContent='Tous les sons sont arrêtés.';}
    </script>
    """, sounds=sounds, admin=is_admin, notice=notice)


# ============================================================
# ADMINISTRATION
# ============================================================

@app.route("/admin", methods=["GET", "POST"])
@login_required
@admin_required
def admin():
    con = connect()
    notice = request.args.get("notice", "")

    if request.method == "POST":
        action = request.form.get("action")

        if action == "maintenance":
            value = "1" if request.form.get("value") == "1" else "0"

            con.execute(
                "UPDATE settings SET value=? WHERE name='maintenance'",
                (value,)
            )
            con.commit()

        elif action == "add_announcement":
            title = request.form.get("announcement_title", "").strip()[:100]
            message = request.form.get("announcement_message", "").strip()[:3000]
            if title and message:
                con.execute("INSERT INTO announcements(title,message) VALUES (?,?)", (title, message))
                con.commit()
                notice = "Annonce générale publiée pour tous les membres."
            else:
                notice = "Le titre et le message de l'annonce sont obligatoires."

        elif action == "edit_announcement":
            announcement_id = request.form.get("announcement_id", type=int)
            title = request.form.get("announcement_title", "").strip()[:100]
            message = request.form.get("announcement_message", "").strip()[:3000]
            if title and message:
                cur = con.execute("UPDATE announcements SET title=?,message=?,updated_at=CURRENT_TIMESTAMP WHERE id=?", (title, message, announcement_id))
                con.commit()
                notice = "Annonce mise à jour." if cur.rowcount else "Annonce introuvable."
            else:
                notice = "Le titre et le message sont obligatoires."

        elif action == "delete_announcement":
            announcement_id = request.form.get("announcement_id", type=int)
            cur = con.execute("DELETE FROM announcements WHERE id=?", (announcement_id,))
            con.commit()
            notice = "Annonce supprimée." if cur.rowcount else "Annonce introuvable."

        elif action == "delete_user":
            user_id = request.form.get("user_id", type=int)
            target = con.execute(
                "SELECT username FROM users WHERE id=? AND role!='admin'",
                (user_id,)
            ).fetchone()
            if target and target["username"] != session.get("user"):
                con.execute(
                    "INSERT OR REPLACE INTO deleted_accounts(username) VALUES (?)",
                    (target["username"],)
                )
                cur = con.execute(
                    "DELETE FROM users WHERE id=? AND role!='admin'",
                    (user_id,)
                )
                con.commit()
                notice = "Le compte " + target["username"] + " a bien été supprimé." if cur.rowcount else "Aucun compte supprimé."
            else:
                notice = "Suppression impossible pour ce compte."

    users = con.execute(
        "SELECT id,username,role FROM users ORDER BY id"
    ).fetchall()

    maintenance = con.execute(
        "SELECT value FROM settings WHERE name='maintenance'"
    ).fetchone()["value"]
    announcements = con.execute("SELECT id,title,message,created_at FROM announcements ORDER BY id DESC").fetchall()

    con.close()

    return page("""
    <h1>Centre administrateur</h1>
    {% if notice %}<div class="notice">{{ notice }}</div>{% endif %}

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
      <h2>📢 Annonces générales</h2>
      <p class="small">Les annonces publiées ici s'affichent en haut des pages pour tous les membres connectés.</p>
      <form method="post" class="announcement-form">
        <input type="hidden" name="csrf" value="{{ csrf_token() }}"><input type="hidden" name="action" value="add_announcement">
        <label>Titre de l'annonce</label><input name="announcement_title" maxlength="100" required placeholder="Ex : Mise à jour NEXUS">
        <label>Message</label><textarea name="announcement_message" maxlength="3000" required placeholder="Écris ton annonce générale ici..."></textarea>
        <button>📢 Publier l'annonce</button>
      </form>
      {% for a in announcements %}
      <div class="card"><h3>{{ a.title }}</h3><p>{{ a.message }}</p><p class="small">{{ a.created_at }}</p>
       <form method="post" class="announcement-form"><input type="hidden" name="csrf" value="{{ csrf_token() }}"><input type="hidden" name="action" value="edit_announcement"><input type="hidden" name="announcement_id" value="{{ a.id }}"><input name="announcement_title" maxlength="100" value="{{ a.title }}" required><textarea name="announcement_message" maxlength="3000" required>{{ a.message }}</textarea><button>Enregistrer les modifications</button></form>
       <form method="post" onsubmit="return confirm('Supprimer cette annonce ?')"><input type="hidden" name="csrf" value="{{ csrf_token() }}"><input type="hidden" name="action" value="delete_announcement"><input type="hidden" name="announcement_id" value="{{ a.id }}"><button>Supprimer l'annonce</button></form>
      </div>
      {% else %}<p class="small">Aucune annonce publiée.</p>{% endfor %}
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
        <button onclick="return confirm('Confirmer la suppression du compte {{ u.username }} ?')">Supprimer ce compte</button>
      </form>
      {% endif %}
      {% endfor %}
    </div>

    <div class="card">
      <h2>Publications</h2>
      <p>Seul l'administrateur peut publier.</p>
      <a class="btn" href="/bookmarks">Gérer les bookmarks</a>
      <a class="btn" href="/code">Gérer les codes</a>
      <a class="btn" href="/wallpapers">Gérer les wallpapers</a>
    </div>
    """,
    users=users,
    maintenance=maintenance,
    announcements=announcements,
    notice=notice)


# ============================================================
# PARAMÈTRES
# ============================================================

@app.route("/settings", methods=["GET", "POST"])
@login_required
def settings_page():
    notice = request.args.get("notice", "")
    con = connect()
    color_row = con.execute("SELECT value FROM settings WHERE name='theme_color'").fetchone()
    current_color = color_row["value"] if color_row else "#68baff"

    if request.method == "POST":
        action = request.form.get("action", "")
        if action == "theme":
            allowed_colors = {"#68baff", "#b18aff", "#57ffc2", "#ffb15c", "#ff6b9d", "#00eaff"}
            color = request.form.get("theme_color", "")
            if color not in allowed_colors:
                notice = "Couleur non autorisée."
            else:
                con.execute("INSERT INTO settings(name,value) VALUES('theme_color',?) ON CONFLICT(name) DO UPDATE SET value=excluded.value", (color,))
                con.commit()
                current_color = color
                notice = "La couleur du site a bien été enregistrée."
        elif action == "password":
            current_password = request.form.get("current_password", "")
            new_password = request.form.get("new_password", "")
            confirm_password = request.form.get("confirm_password", "")
            user = con.execute("SELECT password FROM users WHERE username=?", (session.get("user"),)).fetchone()
            if not user or not check_password_hash(user["password"], current_password):
                notice = "Le mot de passe actuel est incorrect."
            elif len(new_password) < 10:
                notice = "Le nouveau mot de passe doit contenir au moins 10 caractères."
            elif new_password != confirm_password:
                notice = "Les deux nouveaux mots de passe ne correspondent pas."
            else:
                con.execute("UPDATE users SET password=? WHERE username=?", (generate_password_hash(new_password), session.get("user")))
                con.commit()
                notice = "Mot de passe modifié avec succès."

    con.close()
    return page("""
    <h1>Paramètres NEXUS</h1>
    {% if notice %}<div class="notice" role="status">{{ notice }}</div>{% endif %}
    <div class="card">
      <h2>Apparence du site</h2>
      <p class="small">Choisis une couleur : elle sera conservée après ta déconnexion et sur les autres pages.</p>
      <form method="post">
        <input type="hidden" name="csrf" value="{{ csrf_token() }}">
        <input type="hidden" name="action" value="theme">
        <label for="theme_color">Couleur principale</label>
        <select id="theme_color" name="theme_color">
          <option value="#68baff" {% if current_color == '#68baff' %}selected{% endif %}>Bleu cyber</option>
          <option value="#b18aff" {% if current_color == '#b18aff' %}selected{% endif %}>Violet</option>
          <option value="#57ffc2" {% if current_color == '#57ffc2' %}selected{% endif %}>Vert</option>
          <option value="#ffb15c" {% if current_color == '#ffb15c' %}selected{% endif %}>Orange</option>
          <option value="#ff6b9d" {% if current_color == '#ff6b9d' %}selected{% endif %}>Rose</option>
          <option value="#00eaff" {% if current_color == '#00eaff' %}selected{% endif %}>Cyan</option>
        </select>
        <button type="submit">Enregistrer la couleur</button>
      </form>
    </div>
    <div class="card">
      <h2>Sécurité du compte</h2>
      <p class="small">Modification du mot de passe du compte actuellement connecté : <b>{{ session_user }}</b>.</p>
      <form method="post" autocomplete="off">
        <input type="hidden" name="csrf" value="{{ csrf_token() }}">
        <input type="hidden" name="action" value="password">
        <label for="current_password">Mot de passe actuel</label>
        <input id="current_password" name="current_password" type="password" required autocomplete="current-password">
        <label for="new_password">Nouveau mot de passe (10 caractères minimum)</label>
        <input id="new_password" name="new_password" type="password" minlength="10" required autocomplete="new-password">
        <label for="confirm_password">Confirmer le nouveau mot de passe</label>
        <input id="confirm_password" name="confirm_password" type="password" minlength="10" required autocomplete="new-password">
        <button type="submit">Changer le mot de passe</button>
      </form>
    </div>
    <div class="card">
      <h2>Décorations</h2>
      <p>Les guirlandes, les lumières et la neige de Noël restent activées sur le site. 🎄</p>
    </div>
    """, notice=notice, current_color=current_color, session_user=session.get("user", ""))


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
