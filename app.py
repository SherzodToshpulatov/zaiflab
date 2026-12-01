import hmac

from flask import Flask, flash, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

import core
from modules import MODULES, register_modules

MAX_FLAG_UZUNLIGI = 100

app = Flask(__name__)
app.config["SECRET_KEY"] = core.load_secret_key()
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.teardown_appcontext(core.close_db)

core.init_db()
register_modules(app)


@app.context_processor
def inject_globals():
    return {"LEVELS": core.LEVELS, "level": core.current_level(), "MODULES": MODULES}


@app.route("/")
@core.login_required
def index():
    db = core.get_db()
    rows = db.execute(
        "SELECT module, COUNT(*) AS n FROM solves WHERE user_id = ? GROUP BY module",
        (session["user_id"],),
    ).fetchall()
    progress = {r["module"]: r["n"] for r in rows}
    return render_template("index.html", progress=progress)


@app.route("/royxat", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if not (3 <= len(username) <= 32) or not username.isalnum():
            flash("Login 3–32 ta harf/raqamdan iborat bo'lsin.", "danger")
        elif len(password) < 6:
            flash("Parol kamida 6 ta belgi bo'lsin.", "danger")
        else:
            db = core.get_db()
            # Birinchi ro'yxatdan o'tgan foydalanuvchi — o'qituvchi
            is_first = db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0
            try:
                db.execute(
                    "INSERT INTO users (username, password_hash, is_teacher) VALUES (?, ?, ?)",
                    (username, generate_password_hash(password), int(is_first)),
                )
                db.commit()
            except Exception:
                flash("Bu login band.", "danger")
            else:
                flash("Ro'yxatdan o'tdingiz. Endi kiring." +
                      (" Siz o'qituvchi sifatida belgilandingiz." if is_first else ""), "success")
                return redirect(url_for("login"))
    return render_template("register.html")


@app.route("/kirish", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = core.get_db().execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["is_teacher"] = bool(user["is_teacher"])
            session["level"] = "oson"
            return redirect(url_for("index"))
        flash("Login yoki parol noto'g'ri.", "danger")
    return render_template("login.html")


@app.route("/chiqish")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/daraja", methods=["POST"])
@core.login_required
def set_level():
    lvl = request.form.get("level")
    if lvl in core.LEVELS:
        session["level"] = lvl
        flash(f"Daraja: {core.LEVELS[lvl]}", "info")
    return redirect(request.referrer or url_for("index"))


@app.route("/flag", methods=["POST"])
@core.login_required
def submit_flag():
    module = request.form.get("module", "")
    flag = request.form.get("flag", "").strip()
    back = request.referrer or url_for("index")
    if module not in {m["slug"] for m in MODULES if m["active"]}:
        return redirect(back)
    uid = session["user_id"]
    if len(flag) > MAX_FLAG_UZUNLIGI:
        flash("Flag noto'g'ri. Yana urinib ko'ring.", "danger")
        return redirect(back)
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
            return redirect(back)
    flash("Flag noto'g'ri. Yana urinib ko'ring.", "danger")
    return redirect(back)


@app.route("/oqituvchi")
@core.login_required
@core.teacher_required
def teacher():
    db = core.get_db()
    users = db.execute(
        "SELECT id, username, created_at FROM users WHERE is_teacher = 0 ORDER BY username"
    ).fetchall()
    solves = db.execute("SELECT user_id, module, level, solved_at FROM solves").fetchall()
    table = {}
    for s in solves:
        table.setdefault(s["user_id"], {}).setdefault(s["module"], []).append(s["level"])
    return render_template("teacher.html", users=users, table=table)


if __name__ == "__main__":
    # Faqat lokal: 127.0.0.1. Internetga OCHMANG!
    app.run(host="127.0.0.1", port=5000, debug=False)
