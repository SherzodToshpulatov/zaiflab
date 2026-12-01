"""Platforma xavfsizligi: sessiya, login, CSRF, redirect, headerlar, huquqlar."""
import sqlite3
import stat
import threading
import time
from pathlib import Path

import pytest

import app as app_module
import core
from conftest import PAROL, Foydalanuvchi

YANGI = "yangi-parol-99"


def kir(client, username, parol=PAROL, **kw):
    return client.post("/kirish", data={"username": username, "password": parol}, **kw)


def kirgan(client):
    return client.get("/").status_code == 200


def sql(talaba, q, *args):
    with talaba.app.app_context():
        db = core.get_db()
        rows = db.execute(q, args).fetchall()
        db.commit()
        return [tuple(r) for r in rows]


# ------------------------------------------------------------------ Sessiya

def test_chiqishdan_keyin_eski_cookie_ishlamaydi(app, ali):
    eski = ali.client.get_cookie("session").value
    ali.client.post("/chiqish")
    c = app.test_client()
    c.set_cookie("session", eski)
    assert not kirgan(c)


def test_chiqish_faqat_post(ali):
    assert ali.client.get("/chiqish").status_code == 405
    assert kirgan(ali.client)


def test_ochirilgan_foydalanuvchi_sessiyasi_ishlamaydi(ali):
    sql(ali, "DELETE FROM users WHERE id = ?", ali.id)
    assert not kirgan(ali.client)


def test_baza_yangilansa_eski_cookie_boshqa_hisobga_kirmaydi(app, oqituvchi):
    # Baza o'chirilib, kalit qolsa: id=1 endi boshqa odam
    Path(core.DB_PATH).unlink()
    core.init_db()
    yangi = Foydalanuvchi(app, "boshqa")
    assert yangi.id == oqituvchi.id
    assert oqituvchi.client.get("/oqituvchi").status_code == 302
    assert not kirgan(oqituvchi.client)


def test_oqituvchilik_huquqi_bazadan_olinadi(oqituvchi):
    sql(oqituvchi, "UPDATE users SET is_teacher = 0 WHERE id = ?", oqituvchi.id)
    assert oqituvchi.client.get("/oqituvchi").status_code == 302
    assert "qituvchi paneli" not in oqituvchi.client.get("/").get_data(as_text=True)


def test_sessiya_muddati_cheklangan(app, ali):
    assert app.permanent_session_lifetime.total_seconds() <= 24 * 3600
    cookie = kir(app.test_client(), "ali").headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "SameSite=Lax" in cookie


# ----------------------------------------------------------- Ro'yxatdan o'tish

def test_bir_vaqtda_faqat_bitta_oqituvchi(app, monkeypatch):
    # Hash hisoblash oralig'ida ikkala so'rov ham "birinchi" bo'lib qolmasin
    tosiq, asl = threading.Barrier(4), app_module.generate_password_hash

    def sekin(p, *a):
        tosiq.wait(timeout=5)
        return asl(p, *a)
    monkeypatch.setattr(app_module, "generate_password_hash", sekin)
    oqim = [threading.Thread(target=lambda i=i: app.test_client().post(
        "/royxat", data={"username": f"user{i}", "password": PAROL})) for i in range(4)]
    for t in oqim:
        t.start()
    for t in oqim:
        t.join()
    con = sqlite3.connect(core.DB_PATH)
    assert con.execute("SELECT COUNT(*), SUM(is_teacher) FROM users").fetchone() == (4, 1)


@pytest.mark.parametrize("login", ["аli", "ALI", "Ali", "１２３", "al", "a" * 33, "a b c", "=cmd", "<b>x"])
def test_aldamchi_login_rad_etiladi(app, ali, login):
    app.test_client().post("/royxat", data={"username": login, "password": PAROL})
    assert sql(ali, "SELECT COUNT(*) FROM users") == [(3,)]  # ustoz, ali, vali


@pytest.mark.parametrize("parol", ["", "1234567", "a" * 129, "a" * 100_000])
def test_parol_uzunligi(app, parol):
    app.test_client().post("/royxat", data={"username": "yangi", "password": parol})
    assert sqlite3.connect(core.DB_PATH).execute("SELECT COUNT(*) FROM users").fetchone() == (0,)


# --------------------------------------------------------------------- Login

def test_login_rate_limit(app, ali):
    c = app.test_client()
    kodlar = [kir(c, "ali", "xato").status_code for _ in range(12)]
    assert kodlar[:10] == [200] * 10 and kodlar[10:] == [429] * 2
    assert kir(app.test_client(), "ali").status_code == 429  # to'g'ri parol ham, yangi klient ham
    assert kir(app.test_client(), "ALI ").status_code == 429
    assert kir(app.test_client(), "vali").status_code == 302  # boshqalarga ta'sir qilmaydi


def test_login_rate_limit_muddati_otadi(app, ali, monkeypatch):
    for _ in range(11):
        kir(app.test_client(), "ali", "xato")
    keyin = time.time() + 5 * 60 + 1
    monkeypatch.setattr(core.time, "time", lambda: keyin)
    assert kir(app.test_client(), "ali").status_code == 302


def test_muvaffaqiyatli_kirish_hisobni_tozalaydi(app, ali):
    for _ in range(3):
        for _ in range(8):
            kir(app.test_client(), "ali", "xato")
        assert kir(app.test_client(), "ali").status_code == 302


def test_yoq_login_uchun_ham_hash_hisoblanadi(app, monkeypatch):
    chaqiruv, asl = [], app_module.check_password_hash
    monkeypatch.setattr(app_module, "check_password_hash", lambda h, p: chaqiruv.append(h) or asl(h, p))
    assert "Login yoki parol" in kir(app.test_client(), "yoqlogin").get_data(as_text=True)
    assert len(chaqiruv) == 1


def test_juda_uzun_login_va_parol(app):
    assert kir(app.test_client(), "a" * 5000, "b" * 5000).status_code == 200


# ------------------------------------------------- CSRF, redirect, so'rov hajmi

YOZISH = ["/flag", "/daraja", "/kirish", "/royxat", "/chiqish", "/parol", "/oqituvchi/parol/2", "/modul/xss/", "/modul/auth/"]


@pytest.mark.parametrize("url", YOZISH)
@pytest.mark.parametrize("headers", [
    {"Origin": "http://yovuz.example"}, {"Origin": "null"}, {"Origin": "http://localhost:8080"},
    {"Sec-Fetch-Site": "cross-site"}, {"Sec-Fetch-Site": "same-site"}, {"Origin": "http://localhost.yovuz.example"},
])
def test_boshqa_saytdan_post_rad_etiladi(oqituvchi, url, headers):
    assert oqituvchi.client.post(url, data={"level": "qiyin"}, headers=headers).status_code == 403


@pytest.mark.parametrize("headers", [{}, {"Origin": "http://localhost"}, {"Sec-Fetch-Site": "same-origin"},
                                     {"Sec-Fetch-Site": "none"}])
def test_oz_saytidan_post_ishlaydi(ali, headers):
    ali.client.post("/daraja", data={"level": "qiyin"}, headers=headers)
    with ali.client.session_transaction() as s:
        assert s["level"] == "qiyin"


@pytest.mark.parametrize("referer", ["http://yovuz.example/x", "https://localhost.yovuz.example/", "http://localhost//yovuz.example",
                                     "http://localhost/\\yovuz.example", "javascript:alert(1)", "//yovuz.example", "http://["])
@pytest.mark.parametrize("url", ["/daraja", "/flag"])
def test_referer_orqali_ochiq_redirect_yoq(ali, url, referer):
    resp = ali.client.post(url, data={"level": "oson", "module": "sqli"}, headers={"Referer": referer})
    assert resp.status_code == 302 and resp.headers["Location"] == "/"


def test_redirect_oz_sahifasiga_qaytaradi(ali):
    resp = ali.client.post("/daraja", data={"level": "oson"}, headers={"Referer": "http://localhost/modul/path/?fayl=a"})
    assert resp.headers["Location"] == "/modul/path/?fayl=a"


def test_katta_sorov_rad_etiladi(ali):
    assert ali.client.post("/flag", data={"flag": "a" * 1_000_000}).status_code == 413


# ------------------------------------------------------------------ Headerlar

@pytest.mark.parametrize("url", ["/", "/kirish", "/royxat", "/modul/sqli/", "/modul/xss/", "/yoq", "/parol"])
def test_xavfsizlik_headerlari(ali, url):
    h = ali.client.get(url).headers
    assert h["X-Content-Type-Options"] == "nosniff" and h["X-Frame-Options"] == "DENY"
    assert h["Referrer-Policy"] == "same-origin" and h["Cache-Control"] == "no-store"
    csp = h["Content-Security-Policy"]
    assert "object-src 'none'" in csp and "base-uri 'none'" in csp and "form-action 'self'" in csp
    if url != "/modul/xss/":  # u yerda zaiflik ataylab, sandbox iframe ichida
        assert "script-src 'self';" in csp and "frame-ancestors 'none'" in csp


@pytest.mark.parametrize("shablon", sorted((Path(core.BASE_DIR) / "templates").rglob("*.html")), ids=lambda p: p.name)
def test_shablonlarda_inline_js_va_safe_yoq(shablon):
    import re
    t = shablon.read_text()
    assert not re.search(r"<script(?![^>]*\bsrc=)", t) and not re.search(r"<[^>]*\son\w+=", t)
    ifodalar = "".join(re.findall(r"\{\{.*?\}\}|\{%.*?%\}", t, re.S)).replace(" ", "")
    assert "|safe" not in ifodalar and "autoescapefalse" not in ifodalar


# ----------------------------------------------------------- Fayllar va migratsiya

def test_baza_va_kalit_fayli_faqat_egasiga_ochiq(app, ali):
    for nom in ("platform.db", "secret.key"):
        assert stat.S_IMODE((Path(core.DATA_DIR) / nom).stat().st_mode) == 0o600


def test_eski_kalit_fayli_huquqi_toraytiriladi(tmp_path, monkeypatch):
    monkeypatch.setattr(core, "DATA_DIR", str(tmp_path))
    f = tmp_path / "secret.key"
    f.write_text("k")
    f.chmod(0o644)
    assert core.load_secret_key() == "k" and stat.S_IMODE(f.stat().st_mode) == 0o600


def test_eski_baza_migratsiya_qilinadi(app):
    from werkzeug.security import generate_password_hash
    Path(core.DB_PATH).unlink()
    con = sqlite3.connect(core.DB_PATH)
    con.executescript("""
        CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL,
            is_teacher INTEGER NOT NULL DEFAULT 0, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
        CREATE TABLE solves (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL REFERENCES users(id),
            module TEXT NOT NULL, level TEXT NOT NULL, solved_at TEXT DEFAULT CURRENT_TIMESTAMP, UNIQUE(user_id, module, level));
        INSERT INTO solves (user_id, module, level) VALUES (1, 'sqli', 'oson');
    """)
    for nom in ("eski", "eski2"):
        con.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)", (nom, generate_password_hash(PAROL)))
    con.commit()
    oqim = [threading.Thread(target=core.init_db) for _ in range(4)]  # bir nechta worker
    for t in oqim:
        t.start()
    for t in oqim:
        t.join()
    core.init_db()
    tokenlar = [r[0] for r in con.execute("SELECT sessiya FROM users")]
    assert all(tokenlar) and len(set(tokenlar)) == 2
    c = app.test_client()
    assert kir(c, "eski").status_code == 302 and kirgan(c)
    assert con.execute("SELECT COUNT(*) FROM solves").fetchone() == (1,)


# ----------------------------------------------------------------- Parolni almashtirish

def almashtir(client, eski=PAROL, yangi=YANGI):
    return client.post("/parol", data={"eski": eski, "yangi": yangi})


def test_parolni_almashtirish(app, ali):
    boshqa = app.test_client()
    kir(boshqa, "ali")
    assert almashtir(ali.client).status_code == 302
    assert kirgan(ali.client) and not kirgan(boshqa)  # boshqa qurilmalar chiqariladi
    assert kir(app.test_client(), "ali").status_code == 200
    assert kir(app.test_client(), "ali", YANGI).status_code == 302


@pytest.mark.parametrize("eski, yangi", [("xato", YANGI), (PAROL, "qisqa"), (PAROL, "a" * 129), (PAROL, PAROL), ("", "")])
def test_parolni_almashtirish_rad_etiladi(app, ali, eski, yangi):
    assert almashtir(ali.client, eski, yangi).status_code == 200
    assert kir(app.test_client(), "ali").status_code == 302


def test_parolni_almashtirishda_ham_rate_limit(ali):
    kodlar = [almashtir(ali.client, "xato").status_code for _ in range(12)]
    assert kodlar == [200] * 10 + [429] * 2
    assert almashtir(ali.client).status_code == 429
