"""Kuchsiz autentifikatsiya moduli testlari."""
import hashlib
import re
import time
from concurrent.futures import ThreadPoolExecutor
from html import unescape
from pathlib import Path

import pytest

import core
from conftest import FLAG_RE, PAROL
from modules import auth

URL = "/modul/auth/"
DARAJALAR = core.SOLVABLE_LEVELS
YANGI = "yangi-parol-1"


def lugat(nom):
    return (Path(core.BASE_DIR) / "static" / "auth" / nom).read_text().split()


def yubor(talaba, amal="kirish", **form):
    resp = talaba.client.post(URL, data={"amal": amal, **form})
    return resp.status_code, unescape(resp.get_data(as_text=True))


def kir(talaba, login, parol):
    return yubor(talaba, login=login, parol=parol)[1]


def xato(html):
    """Sahifadagi xato. Matnning o'zi manba kod blokida ham bor, shuning uchun alert ichidan olinadi."""
    m = re.search(r'alert-danger">([^<]*)', html)
    return m and m.group(1)


def brute(talaba, login):
    for parol in lugat("parollar.txt"):
        html = kir(talaba, login, parol)
        if "Xush kelibsiz" in html:
            return html
    return ""


def enumeratsiya(talaba):
    return [l for l in lugat("loginlar.txt") if xato(kir(talaba, l, "x")) == "Parol noto'g'ri."]


def vaqt_tokenlari(login, bosh, oxir):
    return [hashlib.md5(f"{login}:{t}".encode()).hexdigest() for t in range(bosh - 1, oxir + 2)]


def token_hujumi(talaba):
    bosh = int(time.time())
    yubor(talaba, "tiklash", login="admin")
    for token in vaqt_tokenlari("admin", bosh, int(time.time())):
        yubor(talaba, "yangi_parol", token=token, yangi=YANGI)
    return kir(talaba, "admin", YANGI)


def hujum(talaba, level):
    talaba.daraja(level)
    if level == "oson":
        return brute(talaba, "admin")
    if level == "orta":
        login, = enumeratsiya(talaba)
        return brute(talaba, login)
    return token_hujumi(talaba)


# ------------------------------------------------------------------ Hujumlar

@pytest.mark.parametrize("level", DARAJALAR)
def test_hujum_flagni_chiqaradi(ali, level):
    assert FLAG_RE.findall(hujum(ali, level)) == [ali.flag(level, "auth")]


@pytest.mark.parametrize("level", list(core.LEVELS))
def test_mijoz_kiradi_lekin_flag_olmaydi(ali, level):
    ali.daraja(level)
    html = kir(ali, auth.MIJOZ, auth.MIJOZ_PAROL)
    assert "Xush kelibsiz, mijoz" in html and not FLAG_RE.search(html)


def test_orta_enumeratsiya_aynan_bitta_login_topadi(ali):
    ali.daraja("orta")
    assert xato(kir(ali, "admin", "x")) == "Foydalanuvchi topilmadi."
    assert enumeratsiya(ali) == [auth_login(ali)]


def auth_login(talaba):
    with talaba.app.app_context():
        return auth.admin_login(talaba.id, "orta")


@pytest.mark.parametrize("level", ["oson", "qiyin", "xavfsiz"])
def test_boshqa_darajalarda_xato_xabari_bir_xil(ali, level):
    ali.daraja(level)
    for login in ("admin", "yoq"):
        assert xato(kir(ali, login, "x")) == "Login yoki parol noto'g'ri."


def test_qiyin_parol_lugatda_yoq(ali):
    ali.daraja("qiyin")
    assert brute(ali, "admin") == ""


@pytest.mark.parametrize("level", ["oson", "orta"])
def test_tiklash_faqat_qiyin_va_xavfsizda(ali, level):
    ali.daraja(level)
    html = yubor(ali, "tiklash", login="mijoz")[1]
    assert "Sizning tiklash" not in html and "Parolni tiklash" not in html


@pytest.mark.parametrize("level", ["qiyin", "xavfsiz"])
def test_admin_xati_talabaga_korinmaydi(ali, level):
    ali.daraja(level)
    assert "Sizning tiklash tokeningiz" in yubor(ali, "tiklash", login="mijoz")[1]
    assert "Sizning tiklash tokeningiz" not in yubor(ali, "tiklash", login="admin")[1]


@pytest.mark.parametrize("level", ["qiyin", "xavfsiz"])
def test_oz_parolini_tiklash_ishlaydi_va_token_bir_martalik(ali, level):
    ali.daraja(level)
    token = re.search(r"tokeningiz: ([\w-]+)", yubor(ali, "tiklash", login="mijoz")[1]).group(1)
    assert "kamida 8" in xato(yubor(ali, "yangi_parol", token=token, yangi="qisqa")[1])
    assert 'alert-info">' in yubor(ali, "yangi_parol", token=token, yangi=YANGI)[1]
    assert auth.TOKEN_XATO == xato(yubor(ali, "yangi_parol", token=token, yangi="boshqa-parol")[1])
    assert "Xush kelibsiz" in kir(ali, "mijoz", YANGI)
    assert "Xush kelibsiz" not in kir(ali, "mijoz", auth.MIJOZ_PAROL)


@pytest.mark.parametrize("level", ["qiyin", "xavfsiz"])
def test_token_muddati_otadi(ali, monkeypatch, level):
    ali.daraja(level)
    token = re.search(r"tokeningiz: ([\w-]+)", yubor(ali, "tiklash", login="mijoz")[1]).group(1)
    keyin = time.time() + auth.TOKEN_MUDDATI + 1
    monkeypatch.setattr(auth.time, "time", lambda: keyin)
    assert auth.TOKEN_XATO == xato(yubor(ali, "yangi_parol", token=token, yangi=YANGI)[1])


# ------------------------------------------------------------ Xavfsiz daraja

@pytest.mark.parametrize("level", DARAJALAR)
def test_xavfsiz_darajada_hujum_ishlamaydi(ali, level, monkeypatch):
    # Rate limitni o'chirib: qolgan himoyalarning o'zi ham yetarli bo'lishi kerak
    monkeypatch.setattr(auth, "urinish_mumkin", lambda *a: True)
    monkeypatch.setattr(auth, "check_password_hash", tez_tekshir(auth.check_password_hash))
    ali.daraja("xavfsiz")
    if level == "oson":
        html = brute(ali, "admin")
    elif level == "orta":
        assert enumeratsiya(ali) == []
        html = brute(ali, auth_login(ali))
    else:
        html = token_hujumi(ali)
    assert not FLAG_RE.search(html) and "Xush kelibsiz" not in html


def tez_tekshir(asl):
    """scrypt sekin: bir xil (hash, parol) juftini testda keshlaymiz."""
    kesh = {}
    return lambda h, p: kesh[h, p] if (h, p) in kesh else kesh.setdefault((h, p), asl(h, p))


@pytest.mark.parametrize("amal, form", [
    ("kirish", {"login": "admin", "parol": "x"}),
    ("tiklash", {"login": "admin"}),
    ("yangi_parol", {"token": "x", "yangi": YANGI}),
])
def test_xavfsiz_rate_limit(ali, vali, amal, form):
    for t in (ali, vali):
        t.daraja("xavfsiz")
    kodlar = [yubor(ali, amal, **form)[0] for _ in range(7)]
    assert kodlar == [200] * 5 + [429] * 2
    assert yubor(vali, amal, **form)[0] == 200  # boshqa talabaga ta'sir qilmaydi


def test_xavfsiz_limitdan_keyin_togri_parol_ham_otmaydi(ali, monkeypatch):
    ali.daraja("xavfsiz")
    for i in range(5):
        kir(ali, f"login{i}", "x")  # loginni almashtirish yordam bermaydi
    assert "Juda ko'p urinish" in xato(kir(ali, "mijoz", auth.MIJOZ_PAROL))
    keyin = time.time() + auth.OYNA + 1
    monkeypatch.setattr(auth.time, "time", lambda: keyin)
    assert "Xush kelibsiz" in kir(ali, "mijoz", auth.MIJOZ_PAROL)


def test_xavfsiz_rate_limit_cookie_bilan_aylanib_otilmaydi(app, ali):
    ali.daraja("xavfsiz")
    eski = ali.client.get_cookie("session").value
    kodlar = []
    for i in range(8):
        c = app.test_client()
        if i % 2:
            c.set_cookie("session", eski)  # eski cookie
        else:
            c.post("/kirish", data={"username": "ali", "password": PAROL})  # qayta kirish
            c.post("/daraja", data={"level": "xavfsiz"})
        kodlar.append(c.post(URL, data={"login": "admin", "parol": "x"}).status_code)
    assert kodlar == [200] * 5 + [429] * 3


def test_rate_limit_parallel_sorovlarda_ham_aniq(app, ali):
    with ThreadPoolExecutor(8) as p:
        natija = list(p.map(lambda _: auth.urinish_mumkin(ali.id, "kirish"), range(40)))
    assert natija.count(True) == auth.MAX_URINISH


def test_xavfsiz_tiklash_login_mavjudligini_oshkor_qilmaydi(ali):
    ali.daraja("xavfsiz")
    ali.client.get(URL)
    assert yubor(ali, "tiklash", login="admin") == yubor(ali, "tiklash", login="yoq-login")


def test_xavfsiz_yoq_login_uchun_ham_hash_hisoblanadi(ali, monkeypatch):
    asl, chaqiruv = auth.check_password_hash, []
    monkeypatch.setattr(auth, "check_password_hash", lambda h, p: chaqiruv.append(h) or asl(h, p))
    ali.daraja("xavfsiz")
    kir(ali, "admin", "x")
    kir(ali, "yoq-login", "x")
    assert len(chaqiruv) == 2
    # bir xil algoritm va parametrlar => bir xil vaqt
    assert chaqiruv[0].split("$")[0] == chaqiruv[1].split("$")[0]


def test_xavfsiz_soxta_parol_bilan_yoq_loginga_kirib_bolmaydi(ali):
    ali.daraja("xavfsiz")
    assert "Xush kelibsiz" not in kir(ali, "yoq-login", auth._SOXTA)


def test_xavfsiz_tokenlar_tasodifiy(ali, monkeypatch):
    monkeypatch.setattr(auth.time, "time", lambda t=time.time(): t)  # vaqt bir xil
    ali.daraja("xavfsiz")
    tokenlar = {re.search(r"tokeningiz: ([\w-]+)", yubor(ali, "tiklash", login="mijoz")[1]).group(1)
                for _ in range(3)}
    assert len(tokenlar) == 3 and all(len(t) >= 43 for t in tokenlar)


# -------------------------------------------------------------- Izolyatsiya

def test_xavfsiz_tiklash_oz_xati_hujumchi_tokenni_almashtirolmaydi(ali):
    # O'z tokeni bilan admin parolini o'zgartirib bo'lmaydi: token login'ga bog'langan
    ali.daraja("xavfsiz")
    token = re.search(r"tokeningiz: ([\w-]+)", yubor(ali, "tiklash", login="mijoz")[1]).group(1)
    yubor(ali, "yangi_parol", token=token, yangi=YANGI, login="admin")
    assert "Xush kelibsiz" not in kir(ali, "admin", YANGI)


def test_platforma_loginiga_tegmaydi(ali):
    with ali.client.session_transaction() as s:
        oldin = dict(s)
    for level in ("oson", "qiyin"):
        hujum(ali, level)
    with ali.client.session_transaction() as s:
        assert {k: s[k] for k in ("user_id", "username", "is_teacher")} == {
            k: oldin[k] for k in ("user_id", "username", "is_teacher")}
    # Platforma hisobi lab'da, lab hisobi platformada ishlamaydi
    assert "Xush kelibsiz" not in kir(ali, "ali", PAROL)
    resp = ali.app.test_client().post("/kirish", data={"username": "admin", "password": YANGI})
    assert resp.status_code == 200


def test_lab_platform_db_ga_yozmaydi(ali):
    for level in DARAJALAR:
        ali.daraja(level)
    oldin = Path(core.DB_PATH).read_bytes()
    hujum(ali, "oson")
    hujum(ali, "qiyin")
    assert Path(core.DB_PATH).read_bytes() == oldin


def test_ozgartirilgan_parol_boshqa_talaba_va_darajaga_tasir_qilmaydi(ali, vali):
    hujum(ali, "qiyin")
    vali.daraja("qiyin")
    assert "Xush kelibsiz" not in kir(vali, "admin", YANGI)
    for level in ("oson", "xavfsiz"):
        ali.daraja(level)
        assert "Xush kelibsiz" not in kir(ali, "admin", YANGI)


def test_lab_holatida_ochiq_parol_va_token_saqlanmaydi(ali):
    hujum(ali, "qiyin")
    token = re.search(r"tokeningiz: (\w+)", yubor(ali, "tiklash", login="mijoz")[1]).group(1)
    xom = (Path(core.DATA_DIR) / "lab_auth.db").read_bytes()
    assert YANGI.encode() not in xom and token.encode() not in xom


def test_lugatlar():
    parollar, loginlar = lugat("parollar.txt"), lugat("loginlar.txt")
    assert 50 <= len(parollar) <= 200 and len(set(parollar)) == len(parollar)
    assert len(set(loginlar)) == len(loginlar)
    assert not {"admin", auth.MIJOZ} & set(loginlar)
    assert auth.MIJOZ_PAROL not in parollar


def test_har_bir_talabaga_turli_javob(app):
    with app.app_context():
        assert len({auth.tanla(i, "parol:oson", auth.PAROLLAR) for i in range(50)}) > 20


# --------------------------------------------------------- Flag topshirish

@pytest.mark.parametrize("level", DARAJALAR)
def test_olingan_flag_solves_jadvaliga_yoziladi(ali, level):
    assert "To'g'ri!" in ali.topshir(FLAG_RE.search(hujum(ali, level)).group(), "auth")
    with ali.app.app_context():
        rows = core.get_db().execute("SELECT user_id, module, level FROM solves").fetchall()
    assert [tuple(r) for r in rows] == [(ali.id, "auth", level)]


@pytest.mark.parametrize("level", DARAJALAR)
def test_boshqa_talabaning_flagi_qabul_qilinmaydi(ali, vali, level):
    flag = FLAG_RE.search(hujum(ali, level)).group()
    assert "Flag noto'g'ri" in vali.topshir(flag, "auth")
    assert vali.yechilgan("auth") == ali.yechilgan("auth") == set()


# ------------------------------------------------------------------- Sahifa

@pytest.mark.parametrize("level", list(core.LEVELS))
def test_sahifada_nazariya_maslahat_va_manba_kod_bor(ali, level):
    ali.daraja(level)
    html = ali.client.get(URL).get_data(as_text=True)
    assert "A07: Identification and Authentication Failures" in html
    assert 3 <= html.count("-maslahatni ochish") <= 4
    assert f"def daraja_{level}(con, form, user_id):" in html
    for nom in ("parollar.txt", "loginlar.txt"):
        assert ali.client.get(f"/static/auth/{nom}").status_code == 200


def test_kirmagan_foydalanuvchi_login_sahifasiga_yonaltiriladi(app):
    for resp in (app.test_client().get(URL), app.test_client().post(URL)):
        assert resp.status_code == 302 and resp.headers["Location"].endswith("/kirish")
