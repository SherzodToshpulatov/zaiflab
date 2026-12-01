import csv
import hmac
import io
import secrets
import sqlite3
from datetime import timedelta
from urllib.parse import urlsplit

from flask import Flask, Response, abort, flash, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

import core
from modules import MODULES, register_modules

MAX_FLAG_UZUNLIGI = 100
MIN_PAROL, MAX_PAROL = 8, 128
REYTING_SONI = 20
QURILMA_COOKIE = "qurilma"

app = Flask(__name__)
app.config["SECRET_KEY"] = core.load_secret_key()
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=12)
app.config["MAX_CONTENT_LENGTH"] = 256 * 1024
app.teardown_appcontext(core.close_db)

core.init_db()
register_modules(app)

# Mavjud bo'lmagan login uchun ham hash hisoblanadi: javob vaqti login borligini oshkor qilmasin
_SOXTA_HASH = generate_password_hash(secrets.token_urlsafe(32))

CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; object-src 'none'; "
       "base-uri 'none'; form-action 'self'; frame-ancestors 'none'")


# ------------------------------------------------------- Umumiy himoya

@app.before_request
def boshqa_saytdan_post_taqiqi():
    """CSRF himoyasi. SameSite=Lax yetmaydi: localhost'ning boshqa portlari ham "same-site"."""
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return
    origin = request.headers.get("Origin")
    if origin is not None and (origin == "null" or _netloc(origin) != request.host):
        abort(403)
    if request.headers.get("Sec-Fetch-Site", "none") not in ("same-origin", "none"):
        abort(403)


@app.after_request
def xavfsizlik_headerlari(resp):
    resp.headers.setdefault("Content-Security-Policy", CSP)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "same-origin"
    if request.endpoint != "static":
        resp.headers["Cache-Control"] = "no-store"
    return resp


def _netloc(url):
    try:
        return urlsplit(url).netloc
    except ValueError:
        return None


def orqaga():
    """Oldingi sahifaga qaytadi — faqat shu saytdagi yo'lga (ochiq redirect bo'lmasin)."""
    referer = request.referrer or ""
    if _netloc(referer) == request.host:
        u = urlsplit(referer)
        if u.path.startswith("/") and not u.path.startswith("//") and "\\" not in u.path:
            return redirect(u.path + ("?" + u.query if u.query else ""))
    return redirect(url_for("index"))


@app.context_processor
def inject_globals():
    return {"LEVELS": core.LEVELS, "level": core.current_level(), "MODULES": MODULES, "user": g.get("user")}


# ---------------------------------------------------- Progress va reyting

def reyting():
    """Talabalar ball bo'yicha; teng bo'lsa, shu ballga oldin yetgan yuqorida."""
    faol = [m["slug"] for m in MODULES if m["active"]]
    rows = core.get_db().execute(
        f"""
        SELECT u.id, u.username, COUNT(*) AS soni, MAX(s.solved_at) AS oxirgi,
               SUM(CASE s.level WHEN 'oson' THEN 1 WHEN 'orta' THEN 2 WHEN 'qiyin' THEN 3 ELSE 0 END) AS ball
        FROM users u JOIN solves s ON s.user_id = u.id
        WHERE u.is_teacher = 0 AND s.module IN ({",".join("?" * len(faol))})
        GROUP BY u.id ORDER BY ball DESC, oxirgi, u.username
        """, faol,
    ).fetchall()
    return [{"orin": n, **dict(r)} for n, r in enumerate(rows, 1)]


def talabalar_progressi():
    db = core.get_db()
    users = db.execute(
        "SELECT id, username, created_at FROM users WHERE is_teacher = 0 ORDER BY username"
    ).fetchall()
    table = {}
    for s in db.execute("SELECT user_id, module, level, solved_at FROM solves").fetchall():
        table.setdefault(s["user_id"], {}).setdefault(s["module"], {})[s["level"]] = s["solved_at"]
    return users, table


@app.route("/")
@core.login_required
def index():
    db = core.get_db()
    rows = db.execute(
        "SELECT module, COUNT(*) AS n FROM solves WHERE user_id = ? GROUP BY module",
        (session["user_id"],),
    ).fetchall()
    progress = {r["module"]: r["n"] for r in rows}
    jadval = reyting()
    ozi = next((r for r in jadval if r["id"] == session["user_id"]), None)
    return render_template(
        "index.html",
        progress=progress,
        reyting=jadval[:REYTING_SONI],
        ozi=ozi if ozi and ozi["orin"] > REYTING_SONI else None,
        jami=len(core.SOLVABLE_LEVELS) * sum(m["active"] for m in MODULES),
    )


# --------------------------------------------------------- Autentifikatsiya

def parol_xatosi(parol):
    if not MIN_PAROL <= len(parol) <= MAX_PAROL:
        return f"Parol {MIN_PAROL}–{MAX_PAROL} ta belgi bo'lsin."
    return None


def kutish_javobi(shablon, soniya, **kw):
    flash(f"Xato urinishlar ko'p. {soniya} soniyadan keyin qayta urining.", "danger")
    return render_template(shablon, **kw), 429, {"Retry-After": str(soniya)}


def urinish_manbasi(user):
    """Tanish qurilma yoki IP. IP — faqat TCP ulanishniki: X-Forwarded-For kabi headerlarni mijoz
    o'zi yozadi, ularga ishonilmaydi (ProxyFix ishlatilmaydi)."""
    nonce = core.qurilma_tekshir(user, request.cookies.get(QURILMA_COOKIE))
    return f"qurilma:{nonce}" if nonce else f"ip:{request.remote_addr}"


def tanish_qurilma(resp, user):
    resp.set_cookie(QURILMA_COOKIE, core.qurilma_yarat(user), max_age=core.QURILMA_MUDDATI,
                    httponly=True, samesite="Lax")
    return resp


def parol_ornat(user_id, parol, almashtirish=False):
    """Yangi parol: barcha ochiq sessiyalar va tanish qurilmalar bekor bo'ladi."""
    sessiya = core.yangi_sessiya()
    db = core.get_db()
    db.execute("UPDATE users SET password_hash = ?, sessiya = ?, parol_almashtirish = ?, "
               "qurilma_avlodi = ? WHERE id = ?",
               (generate_password_hash(parol), sessiya, int(almashtirish), core.yangi_sessiya(), user_id))
    db.commit()
    return sessiya


@app.route("/royxat", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        # Faqat ASCII: kirillcha "а" bilan boshqa talabaga o'xshash login ochib bo'lmasin
        if not (3 <= len(username) <= 32) or not (username.isascii() and username.isalnum()):
            flash("Login 3–32 ta lotin harfi/raqamdan iborat bo'lsin.", "danger")
        elif parol_xatosi(password):
            flash(parol_xatosi(password), "danger")
        else:
            password_hash = generate_password_hash(password)
            db = core.get_db()
            try:
                # Tekshirish va yozish bitta tranzaksiyada: o'qituvchi faqat bitta bo'ladi
                db.execute("BEGIN IMMEDIATE")
                if db.execute("SELECT 1 FROM users WHERE username = ? COLLATE NOCASE", (username,)).fetchone():
                    raise sqlite3.IntegrityError
                # Birinchi ro'yxatdan o'tgan foydalanuvchi — o'qituvchi
                is_first = db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0
                db.execute(
                    "INSERT INTO users (username, password_hash, is_teacher, sessiya, qurilma_avlodi) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (username, password_hash, int(is_first), core.yangi_sessiya(), core.yangi_sessiya()),
                )
                db.commit()
            except sqlite3.IntegrityError:
                db.rollback()
                flash("Bu login band.", "danger")
            else:
                flash("Ro'yxatdan o'tdingiz. Endi kiring." +
                      (" Siz o'qituvchi sifatida belgilandingiz." if is_first else ""), "success")
                return redirect(url_for("login"))
    return render_template("register.html", min_parol=MIN_PAROL, max_parol=MAX_PAROL)


@app.route("/kirish", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")[:MAX_PAROL + 1]
        user = core.get_db().execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()
        manba = urinish_manbasi(user)
        ruxsat, soniya = core.urinish_boshla(username, manba)
        if not ruxsat:
            return kutish_javobi("login.html", soniya)
        togri = check_password_hash(user["password_hash"] if user else _SOXTA_HASH, password)
        if user and togri:
            core.urinish_tozala(username, manba)
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["is_teacher"] = bool(user["is_teacher"])
            session["sessiya"] = user["sessiya"]
            session["level"] = "oson"
            return tanish_qurilma(redirect(url_for("index")), user)
        flash(f"Login yoki parol noto'g'ri. Keyingi urinish {soniya} soniyadan keyin.", "danger")
    return render_template("login.html")


@app.route("/chiqish", methods=["POST"])
def logout():
    user = core.load_user()
    if user:
        # Cookie'ning nusxasi ham ishlamasin: server tomonidagi belgi almashadi
        db = core.get_db()
        db.execute("UPDATE users SET sessiya = ? WHERE id = ?", (core.yangi_sessiya(), user["id"]))
        db.commit()
    g.user = None
    session.clear()
    return redirect(url_for("login"))


@app.route("/parol", methods=["GET", "POST"])
@core.login_required
def change_password():
    if request.method == "POST":
        eski = request.form.get("eski", "")[:MAX_PAROL + 1]
        yangi = request.form.get("yangi", "")
        manba = urinish_manbasi(g.user)
        ruxsat, soniya = core.urinish_boshla(g.user["username"], manba)
        if not ruxsat:
            return kutish_javobi("password.html", soniya, min_parol=MIN_PAROL, max_parol=MAX_PAROL)
        togri = check_password_hash(g.user["password_hash"], eski)
        if togri:  # yangi parol yaroqsiz bo'lsa ham, bu xato urinish emas
            core.urinish_tozala(g.user["username"], manba)
        if not togri:
            flash(f"Joriy parol noto'g'ri. Keyingi urinish {soniya} soniyadan keyin.", "danger")
        elif parol_xatosi(yangi) or yangi == eski:
            flash(parol_xatosi(yangi) or "Yangi parol eskisidan farq qilsin.", "danger")
        else:
            session["sessiya"] = parol_ornat(g.user["id"], yangi)
            flash("Parol almashtirildi. Boshqa qurilmalardagi sessiyalar yopildi.", "success")
            # Eski cookie'lar bekor bo'ldi; parolni hozirgina isbotlagan brauzer yangisini oladi
            return tanish_qurilma(redirect(url_for("index")), core.load_user())
    return render_template("password.html", min_parol=MIN_PAROL, max_parol=MAX_PAROL)


@app.route("/daraja", methods=["POST"])
@core.login_required
def set_level():
    lvl = request.form.get("level")
    if lvl in core.LEVELS:
        session["level"] = lvl
        flash(f"Daraja: {core.LEVELS[lvl]}", "info")
    return orqaga()


@app.route("/flag", methods=["POST"])
@core.login_required
def submit_flag():
    module = request.form.get("module", "")
    flag = request.form.get("flag", "").strip()
    if module not in {m["slug"] for m in MODULES if m["active"]}:
        return orqaga()
    uid = session["user_id"]
    if len(flag) > MAX_FLAG_UZUNLIGI:
        flash("Flag noto'g'ri. Yana urinib ko'ring.", "danger")
        return orqaga()
    for lvl in core.SOLVABLE_LEVELS:
        # Baytlarda solishtiramiz: compare_digest ASCII bo'lmagan str ni qabul qilmaydi
        if hmac.compare_digest(flag.encode(), core.make_flag(uid, module, lvl).encode()):
            db = core.get_db()
            db.execute(
                "INSERT OR IGNORE INTO solves (user_id, module, level) VALUES (?, ?, ?)",
                (uid, module, lvl),
            )
            db.commit()
            flash(f"🎉 To'g'ri! '{core.LEVELS[lvl]}' darajasi yechildi.", "success")
            return orqaga()
    flash("Flag noto'g'ri. Yana urinib ko'ring.", "danger")
    return orqaga()


# --------------------------------------------------------- O'qituvchi paneli

def oqituvchi_sahifasi(tiklangan=None):
    users, table = talabalar_progressi()
    return render_template("teacher.html", users=users, table=table, tiklangan=tiklangan,
                           bloklangan=core.bloklangan_hisoblar())


@app.route("/oqituvchi")
@core.login_required
@core.teacher_required
def teacher():
    return oqituvchi_sahifasi()


@app.route("/oqituvchi/ochish/<int(max=2147483647):user_id>", methods=["POST"])
@core.login_required
@core.teacher_required
def unlock_account(user_id):
    user = core.get_db().execute("SELECT username FROM users WHERE id = ?", (user_id,)).fetchone()
    if user is None:
        abort(404)
    core.qurilmalarni_bekor_qil(user_id)
    core.urinish_tozala(user["username"])
    flash(f"{user['username']} hisobi ochildi, tanish qurilmalari bekor qilindi.", "success")
    return redirect(url_for("teacher"))


def csv_katak(matn):
    """Excel/LibreOffice formulasi sifatida bajarilmasin (CSV injection)."""
    matn = str(matn)
    return "'" + matn if matn[:1] in ("=", "+", "-", "@", "\t", "\r", "\n") else matn


@app.route("/oqituvchi/eksport.csv")
@core.login_required
@core.teacher_required
def export_csv():
    users, table = talabalar_progressi()
    ballar = {r["id"]: r for r in reyting()}
    ustunlar = [(m, l) for m in MODULES if m["active"] for l in core.SOLVABLE_LEVELS]
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["Login", "Ro'yxatdan o'tgan (UTC)", "O'rin", "Ball", "Yechilgan"] +
               [f"{m['title']} ({core.LEVELS[l]})" for m, l in ustunlar])
    for u in users:
        r = ballar.get(u["id"], {"orin": "", "ball": 0, "soni": 0})
        w.writerow([csv_katak(u["username"]), u["created_at"], r["orin"], r["ball"], r["soni"]] +
                   [table.get(u["id"], {}).get(m["slug"], {}).get(l, "") for m, l in ustunlar])
    # BOM — Excel UTF-8 ekanini tanishi uchun
    return Response("﻿" + out.getvalue(), content_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": "attachment; filename=zaiflab-progress.csv"})


@app.route("/oqituvchi/parol/<int(max=2147483647):user_id>", methods=["POST"])
@core.login_required
@core.teacher_required
def reset_password(user_id):
    user = core.get_db().execute(
        "SELECT * FROM users WHERE id = ? AND is_teacher = 0", (user_id,)
    ).fetchone()
    if user is None:
        abort(404)
    parol = secrets.token_urlsafe(9)
    parol_ornat(user["id"], parol, almashtirish=True)
    core.urinish_tozala(user["username"])
    # Parol flash orqali emas, to'g'ridan-to'g'ri sahifada: flash cookie'da ochiq saqlanadi
    return oqituvchi_sahifasi(tiklangan=(user["username"], parol))


if __name__ == "__main__":
    # Faqat lokal: 127.0.0.1. Internetga OCHMANG!
    app.run(host="127.0.0.1", port=5000, debug=False)
