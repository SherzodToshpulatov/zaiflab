"""O'qituvchi paneli (CSV eksport, parol tiklash), reyting va "Qanday tuzatildi?" bo'limlari."""
import csv
import io
import re
from html import unescape

import pytest

import app as app_module
import core
from conftest import FLAG_RE, PAROL, Foydalanuvchi
from modules import MODULES

CSV = "/oqituvchi/eksport.csv"


def yech(talaba, *juftlar, vaqt=None):
    with talaba.app.app_context():
        db = core.get_db()
        for modul, level in juftlar:
            db.execute("INSERT INTO solves (user_id, module, level, solved_at) VALUES (?, ?, ?, COALESCE(?, CURRENT_TIMESTAMP))",
                       (talaba.id, modul, level, vaqt))
        db.commit()


def jadval(oqituvchi):
    matn = oqituvchi.client.get(CSV).data.decode("utf-8-sig")
    return list(csv.DictReader(io.StringIO(matn)))


def tikla(oqituvchi, user_id):
    resp = oqituvchi.client.post(f"/oqituvchi/parol/{user_id}")
    m = re.search(r'class="vaqtinchalik">([^<]+)<', resp.get_data(as_text=True))
    return resp, m and m.group(1)


def kir(client, username, parol):
    return client.post("/kirish", data={"username": username, "password": parol})


# ---------------------------------------------------------------- CSV eksport

def test_csv_tarkibi(oqituvchi, ali, vali):
    yech(ali, ("sqli", "oson"), ("jwt", "qiyin"), vaqt="2026-01-02 03:04:05")
    qatorlar = {q["Login"]: q for q in jadval(oqituvchi)}
    assert set(qatorlar) == {"ali", "vali"}  # o'qituvchi yo'q
    q = qatorlar["ali"]
    assert (q["O'rin"], q["Ball"], q["Yechilgan"]) == ("1", "4", "2")
    assert q["SQL Injection (Oson)"] == q["JWT zaifliklari (Qiyin)"] == "2026-01-02 03:04:05"
    assert q["XSS (Oson)"] == ""
    assert (qatorlar["vali"]["O'rin"], qatorlar["vali"]["Ball"]) == ("", "0")
    assert len(q) == 5 + 3 * len(MODULES)


def test_csv_headerlari(oqituvchi):
    resp = oqituvchi.client.get(CSV)
    assert resp.mimetype == "text/csv" and resp.data.startswith(b"\xef\xbb\xbf")
    assert "attachment" in resp.headers["Content-Disposition"] and resp.headers["X-Content-Type-Options"] == "nosniff"


def test_csv_da_maxfiy_malumot_yoq(oqituvchi, ali):
    matn = oqituvchi.client.get(CSV).get_data(as_text=True)
    assert "scrypt" not in matn and "sessiya" not in matn.lower() and not FLAG_RE.search(matn)


@pytest.mark.parametrize("login", ["=HYPERLINK(1)", "+1", "-1", "@SUM(A1)", "\t=1"])
def test_csv_formula_injection(oqituvchi, login):
    # Yangi loginlar ASCII harf/raqam, lekin eski bazada boshqacha bo'lishi mumkin
    with oqituvchi.app.app_context():
        core.get_db().execute("INSERT INTO users (username, password_hash, sessiya) VALUES (?, 'x', 'y')", (login,))
        core.get_db().commit()
    assert [q["Login"] for q in jadval(oqituvchi)] == ["'" + login]


# --------------------------------------------------------------- Parolni tiklash

def test_parol_tiklash_toliq_jarayon(app, oqituvchi, ali):
    resp, parol = tikla(oqituvchi, ali.id)
    assert resp.status_code == 200 and len(parol) >= 12
    assert ali.client.get("/").status_code == 302  # eski sessiya yopildi
    assert kir(app.test_client(), "ali", PAROL).status_code == 200  # eski parol ishlamaydi
    c = app.test_client()
    assert kir(c, "ali", parol).status_code == 302
    # Parol almashtirilmaguncha hech qaysi sahifa ochilmaydi
    for url in ("/", "/modul/sqli/", "/oqituvchi"):
        assert c.get(url).headers["Location"] == "/parol"
    assert c.post("/flag", data={"module": "sqli", "flag": ali.flag("oson")}).headers["Location"] == "/parol"
    assert ali.yechilgan() == set()
    assert c.post("/parol", data={"eski": parol, "yangi": parol}).status_code == 200
    assert c.post("/parol", data={"eski": parol, "yangi": "meniki-2026"}).status_code == 302
    assert c.get("/").status_code == 200
    assert kir(app.test_client(), "ali", parol).status_code == 200


def test_parol_progressni_ochirmaydi(oqituvchi, ali):
    yech(ali, ("sqli", "oson"))
    tikla(oqituvchi, ali.id)
    assert ali.yechilgan() == {"oson"}


def test_tiklangan_parol_bir_marta_korinadi_va_cookieda_yoq(oqituvchi, ali):
    resp, parol = tikla(oqituvchi, ali.id)
    assert "Set-Cookie" not in resp.headers and resp.headers["Cache-Control"] == "no-store"
    assert parol not in oqituvchi.client.get("/oqituvchi").get_data(as_text=True)
    with oqituvchi.client.session_transaction() as s:
        assert parol not in str(dict(s))


def test_har_safar_yangi_parol(oqituvchi, ali):
    assert tikla(oqituvchi, ali.id)[1] != tikla(oqituvchi, ali.id)[1]


def test_tiklash_login_blokini_ochadi(app, oqituvchi, ali):
    for _ in range(11):
        kir(app.test_client(), "ali", "xato")
    _, parol = tikla(oqituvchi, ali.id)
    assert kir(app.test_client(), "ali", parol).status_code == 302


def test_boshqa_talabaga_tasir_qilmaydi(oqituvchi, ali, vali):
    tikla(oqituvchi, ali.id)
    assert vali.client.get("/").status_code == 200


@pytest.mark.parametrize("user_id", ["1", "999", "0", "2147483648", "9" * 30, "-1", "abc"])
def test_oqituvchi_va_yoq_foydalanuvchi_tiklanmaydi(oqituvchi, ali, user_id):
    assert oqituvchi.client.post(f"/oqituvchi/parol/{user_id}").status_code == 404
    assert oqituvchi.client.get("/").status_code == 200


def test_tiklash_faqat_post(oqituvchi, ali):
    assert oqituvchi.client.get(f"/oqituvchi/parol/{ali.id}").status_code == 405


# --------------------------------------------------------------------- Huquqlar

@pytest.mark.parametrize("usul, url", [("get", "/oqituvchi"), ("get", CSV), ("post", "/oqituvchi/parol/3")])
def test_talaba_va_mehmon_kira_olmaydi(app, ali, vali, usul, url):
    resp = getattr(ali.client, usul)(url)
    assert resp.status_code == 302 and resp.headers["Location"] == "/"
    resp = getattr(app.test_client(), usul)(url)
    assert resp.status_code == 302 and resp.headers["Location"] == "/kirish"
    assert vali.client.get("/").status_code == 200  # parol tiklanmagan


def test_cookiedagi_is_teacher_huquq_bermaydi(ali):
    with ali.client.session_transaction() as s:
        s["is_teacher"] = True
    assert ali.client.get(CSV).status_code == 302


# ---------------------------------------------------------------------- Reyting

def reyting_qatorlari(talaba):
    html = unescape(talaba.client.get("/").get_data(as_text=True))
    if '<table class="reyting">' not in html:
        return []
    tana = html.split('<table class="reyting">')[1].split("</table>")[0].split("<tbody>")[1]
    return [[re.sub(r"<[^>]+>", "", k).strip() for k in re.findall(r"<td>(.*?)</td>", q, re.S)]
            for q in re.findall(r"<tr.*?</tr>", tana, re.S)]


def test_reyting_bosh(ali):
    assert "Hali hech kim flag topshirmagan" in unescape(ali.client.get("/").get_data(as_text=True))


def test_reyting_tartibi_va_ball(oqituvchi, ali, vali):
    yech(ali, ("sqli", "oson"), ("xss", "oson"), ("idor", "oson"))  # 3 ta, 3 ball
    yech(vali, ("sqli", "qiyin"), ("sqli", "orta"))  # 2 ta, 5 ball
    yech(oqituvchi, ("sqli", "oson"), ("sqli", "orta"), ("sqli", "qiyin"))  # reytingda yo'q
    assert reyting_qatorlari(ali) == [["🥇", "vali", "2 / 30", "5"], ["🥈", "ali siz", "3 / 30", "3"]]


def test_reyting_teng_ballda_oldin_yetgan_yuqorida(ali, vali):
    yech(ali, ("sqli", "oson"), vaqt="2026-01-02 00:00:00")
    yech(vali, ("sqli", "oson"), vaqt="2026-01-01 00:00:00")
    assert [q[1] for q in reyting_qatorlari(ali)] == ["vali", "ali siz"]


def test_reyting_faol_bolmagan_modulni_hisoblamaydi(ali, monkeypatch):
    yech(ali, ("sqli", "oson"), ("yoq", "qiyin"), ("xss", "qiyin"))
    monkeypatch.setitem(next(m for m in MODULES if m["slug"] == "xss"), "active", False)
    assert reyting_qatorlari(ali) == [["🥇", "ali siz", "1 / 27", "1"]]


def test_reyting_royxatdan_tashqarida_oz_orni_korinadi(ali, vali, monkeypatch):
    monkeypatch.setattr(app_module, "REYTING_SONI", 1)
    yech(ali, ("sqli", "oson"))
    yech(vali, ("sqli", "qiyin"))
    assert [q[1] for q in reyting_qatorlari(ali)] == ["vali", "ali siz"]
    assert [q[1] for q in reyting_qatorlari(vali)] == ["vali siz"]


def test_reyting_flag_topshirilganda_yangilanadi(ali):
    ali.topshir(ali.flag("orta", "ssrf"), "ssrf")
    assert reyting_qatorlari(ali) == [["🥇", "ali siz", "1 / 30", "2"]]


def test_reyting_faqat_kirganlarga(app):
    assert app.test_client().get("/").status_code == 302


# ---------------------------------------------------- "Qanday tuzatildi?" bo'limi

@pytest.mark.parametrize("slug", [m["slug"] for m in MODULES])
def test_tuzatish_bolimi_faqat_xavfsiz_darajada(ali, slug):
    for level in core.LEVELS:
        ali.daraja(level)
        html = unescape(ali.client.get(f"/modul/{slug}/").get_data(as_text=True))
        assert ("Qanday tuzatildi?" in html) == (level == "xavfsiz")
    assert "Muammo:" in html and "Tuzatilgan:" in html
    assert 3 <= html.split("Tuzatilgan:")[1].split("</details>")[0].count("<li>") <= 5


def test_xss_tuzatishida_jinja_misoli_korinadi(ali):
    ali.daraja("xavfsiz")
    assert "<b>{{ q }}</b>   (Jinja" in unescape(ali.client.get("/modul/xss/").get_data(as_text=True))


def test_uchinchi_foydalanuvchi_ham_talaba(app, oqituvchi, ali, vali):
    assert not Foydalanuvchi(app, "uchinchi").is_teacher
