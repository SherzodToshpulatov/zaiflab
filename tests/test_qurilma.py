"""Tanish qurilma cookie'si (OWASP device cookie) va mijoz IP'sini aniqlash."""
import ast
import hashlib
import http.client
import os
import re
import socket
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlencode

import pytest

import core
from conftest import PAROL, Foydalanuvchi

ILDIZ = Path(core.BASE_DIR)
YANGI = "yangi-parol-99"


def kir(client, username="ali", parol=PAROL, ip="127.0.0.1", **kw):
    return client.post("/kirish", data={"username": username, "password": parol}, environ_base={"REMOTE_ADDR": ip}, **kw)


def qurilma(client):
    c = client.get_cookie("qurilma")
    return c and c.value


def klient(app, cookie):
    c = app.test_client()
    if cookie is not None:
        c.set_cookie("qurilma", cookie)
    return c


def hujum(app, soat, n=10, username="ali"):
    """Begona qurilmadan n ta xato: kutish tugashi bilan yana uriladi, oxirida hisob kutishda qoladi."""
    for i in range(n):
        r = kir(app.test_client(), username, "xato")
        while r.status_code == 429:
            soat.otkaz(int(r.headers["Retry-After"]))
            r = kir(app.test_client(), username, "xato")
        assert r.status_code == 200
    assert kir(app.test_client(), username, "xato").status_code == 429


@pytest.fixture
def cookie(app, ali, soat):
    c = app.test_client()
    assert kir(c).status_code == 302
    return qurilma(c)


# ------------------------------------------------------------------ Cookie'ning o'zi

def test_cookie_atributlari(app, ali):
    resp = kir(app.test_client())
    c = next(h for h in resp.headers.getlist("Set-Cookie") if h.startswith("qurilma="))
    assert "HttpOnly" in c and "SameSite=Lax" in c and f"Max-Age={30 * 24 * 3600};" in c
    assert re.match(r"qurilma=[0-9a-f]{32}\.[0-9]+\.[0-9a-f]{64};", c)


def test_cookie_faqat_muvaffaqiyatli_kirishda(app, ali, soat):
    c = app.test_client()
    c.get("/kirish")
    kir(c, parol="xato")
    kir(c)  # kutish: 429
    kir(c, "yoqlogin")
    assert qurilma(c) is None


def test_nonce_har_safar_yangi(app, ali):
    a, b = app.test_client(), app.test_client()
    kir(a), kir(b)
    assert qurilma(a).split(".")[0] != qurilma(b).split(".")[0]


def test_cookie_parolsiz_kirgizmaydi(app, cookie):
    c = klient(app, cookie)
    assert c.get("/").status_code == 302
    assert kir(c, parol="xato").status_code == 200 and c.get("/").status_code == 302


def test_chiqishdan_keyin_ham_qoladi(app, ali):
    ali.client.post("/chiqish")
    assert qurilma(ali.client)


# ------------------------------------------------------------------- Asosiy himoya

def test_hujum_paytida_egasi_tanish_qurilmadan_darhol_kiradi(app, cookie, soat):
    """Hujumchi va ega bitta IP ortida (Docker NAT), soat siljimaydi — ega kutmaydi."""
    for _ in range(5):
        hujum(app, soat)
        ega = klient(app, cookie)
        assert kir(ega).status_code == 302 and ega.get("/").status_code == 200
        assert kir(app.test_client()).status_code == 429  # begona qurilma hali ham kutmoqda


def test_egasining_kirishi_hujumchi_hisobini_tozalamaydi(app, cookie, soat):
    hujum(app, soat, 6)
    soat.otkaz(60)
    assert kir(klient(app, cookie)).status_code == 302
    assert "60 soniyadan keyin" in kir(app.test_client(), parol="xato").get_data(as_text=True)


def test_tanish_qurilma_ham_kechiktiriladi(app, cookie, soat):
    # O'g'irlangan cookie cheksiz urinish bermaydi
    for kutish in (1, 2, 4, 8, 16, 32, 60):
        assert f"{kutish} soniyadan keyin" in kir(klient(app, cookie), parol="xato").get_data(as_text=True)
        for ip in ("127.0.0.1", "10.0.0.9"):  # IP almashtirish yordam bermaydi
            assert kir(klient(app, cookie), ip=ip).status_code == 429
        soat.otkaz(kutish)
    assert kir(klient(app, cookie)).status_code == 302


def test_qurilmadagi_xatolar_boshqa_qurilma_va_ipga_tasir_qilmaydi(app, ali, soat):
    a, b = app.test_client(), app.test_client()
    kir(a), kir(b)
    kir(a, parol="xato")
    assert kir(a).status_code == 429
    assert kir(b).status_code == 302 and kir(app.test_client()).status_code == 302


def test_parol_sahifasida_ham_alohida_hisob(app, cookie, soat):
    ega = klient(app, cookie)
    kir(ega)
    hujum(app, soat)
    assert ega.post("/parol", data={"eski": PAROL, "yangi": YANGI}).status_code == 302


def test_panelda_manba_korinadi_nonce_korinmaydi(app, oqituvchi, cookie, soat):
    kir(klient(app, cookie), parol="xato")
    html = oqituvchi.client.get("/oqituvchi").get_data(as_text=True)
    assert "<code>tanish qurilma</code>" in html and cookie.split(".")[0] not in html


# ------------------------------------------------------------- Soxta va begona cookie

def begona(app, cookie):
    """Cookie qabul qilinmasligi: IP hisobi kutishda, shuning uchun to'g'ri parol ham 429."""
    return kir(klient(app, cookie)).status_code == 429


@pytest.mark.parametrize("buz", [
    lambda n, v, i: f"{'0' * 32}.{v}.{i}", lambda n, v, i: f"{n}.{int(v) + 1}.{i}", lambda n, v, i: f"{n}.{v}.{'0' * 64}",
    lambda n, v, i: f"{n}.{v}.", lambda n, v, i: f"{n}.{v}", lambda n, v, i: f"{n}.{v}.{i}x", lambda n, v, i: f"{n}.{v}.{i.upper()}",
    lambda n, v, i: f"{n}.0{v}.{i}", lambda n, v, i: f"{n}.{v}.{i}.{i}", lambda n, v, i: "", lambda n, v, i: "a" * 3000,
    lambda n, v, i: f"{n}.-1.{i}", lambda n, v, i: f"{n}.{'9' * 12}.{i}", lambda n, v, i: f"{n}.{v}.{'é' * 64}",
    lambda n, v, i: f"{n}.{'٣' * 10}.{i}",
    lambda n, v, i: f"{n}.{v}.{hashlib.sha256(f'ali{n}{v}'.encode()).hexdigest()}",
])
def test_buzilgan_cookie_qabul_qilinmaydi(app, cookie, soat, buz):
    kir(app.test_client(), parol="xato")
    assert begona(app, buz(*cookie.split(".")))
    assert not begona(app, cookie)  # nazorat: asl cookie ishlaydi


def test_boshqa_talabaning_cookiesi_yaramaydi(app, vali, cookie, soat):
    c = app.test_client()
    kir(c, "vali")
    kir(app.test_client(), parol="xato")
    assert begona(app, qurilma(c))


def test_cookie_loginga_ham_boglangan(app, vali, cookie, soat):
    # Avlodlar bir xil bo'lib qolsa ham, boshqa loginning cookie'si yaramaydi
    c = app.test_client()
    kir(c, "vali")
    with app.app_context():
        core.get_db().execute("UPDATE users SET qurilma_avlodi = 'bir-xil'")
        ali, vali_q = (core.get_db().execute("SELECT * FROM users WHERE username = ?", (n,)).fetchone() for n in ("ali", "vali"))
        valiniki, aliniki = core.qurilma_yarat(vali_q), core.qurilma_yarat(ali)
        assert core.qurilma_tekshir(ali, aliniki)
        assert core.qurilma_tekshir(ali, valiniki) is None


def test_boshqa_kalit_bilan_imzolangan_yaramaydi(app, cookie, soat, monkeypatch):
    kir(app.test_client(), parol="xato")
    with app.app_context():
        user = core.get_db().execute("SELECT * FROM users WHERE username = 'ali'").fetchone()
        monkeypatch.setitem(app.config, "SECRET_KEY", "boshqa")
        soxta = core.qurilma_yarat(user)
    monkeypatch.undo()
    monkeypatch.setattr(core, "hozir", lambda: soat.vaqt)
    assert begona(app, soxta)


def test_imzo_kaliti_boshqa_maqsadlardan_ajratilgan(app, cookie):
    # SECRET_KEY ning o'zi bilan imzolansa, boshqa joydagi HMAC bu yerda ishlatilishi mumkin edi
    import hmac
    nonce, vaqt, imzo = cookie.split(".")
    with app.app_context():
        avlod = core.get_db().execute("SELECT qurilma_avlodi FROM users WHERE username = 'ali'").fetchone()[0]
    xabar = "\n".join(("ali", avlod, nonce, vaqt)).encode()
    assert hmac.new(app.config["SECRET_KEY"].encode(), xabar, hashlib.sha256).hexdigest() != imzo


@pytest.mark.parametrize("otgan, yaroqli", [(30 * 86400 - 1, True), (30 * 86400, False), (365 * 86400, False), (-61, False)])
def test_muddat_serverda_tekshiriladi(app, cookie, soat, otgan, yaroqli):
    soat.otkaz(otgan)
    kir(app.test_client(), parol="xato")
    assert begona(app, cookie) != yaroqli


def test_baza_qayta_yaratilsa_eski_cookie_yaramaydi(app, cookie, soat):
    Path(core.DB_PATH).unlink()
    core.init_db()
    Foydalanuvchi(app, "ustoz"), Foydalanuvchi(app, "ali")
    kir(app.test_client(), parol="xato")
    assert begona(app, cookie)


def test_yoq_login_cookie_bilan_ham_farq_qilmaydi(app, cookie, soat):
    a, b = (kir(klient(app, c), "yoqlogin", "xato") for c in (cookie, None))
    assert (a.status_code, b.status_code) == (200, 429)  # ikkalasi bitta IP hisobida
    assert not any(h.startswith("qurilma=") for h in a.headers.getlist("Set-Cookie"))


# ------------------------------------------------------------------- Bekor qilish

def ikki_cookie(app):
    natija = []
    for _ in range(2):
        c = app.test_client()
        kir(c)
        natija.append(qurilma(c))
    return natija


def test_parol_almashganda_barchasi_bekor(app, ali, soat):
    eskilar = [*ikki_cookie(app), qurilma(ali.client)]
    assert ali.client.post("/parol", data={"eski": PAROL, "yangi": YANGI}).status_code == 302
    kir(app.test_client(), parol="xato")
    for c in eskilar:
        assert kir(klient(app, c), parol=YANGI).status_code == 429
    # Parolni almashtirgan brauzer yangi cookie oladi
    assert kir(klient(app, qurilma(ali.client)), parol=YANGI).status_code == 302


def test_ochish_barchasini_bekor_qiladi(app, oqituvchi, ali, soat):
    eskilar = ikki_cookie(app)
    oqituvchi.client.post(f"/oqituvchi/ochish/{ali.id}")
    kir(app.test_client(), parol="xato")
    assert all(begona(app, c) for c in eskilar)
    assert ali.client.get("/").status_code == 200  # sessiya yopilmaydi


def test_ochishdan_keyin_qayta_kirgan_yangi_cookie_oladi(app, oqituvchi, ali, soat):
    hujum(app, soat)
    oqituvchi.client.post(f"/oqituvchi/ochish/{ali.id}")
    c = app.test_client()
    assert kir(c).status_code == 302
    hujum(app, soat)
    assert kir(klient(app, qurilma(c))).status_code == 302


def test_parol_tiklanganda_barchasi_bekor(app, oqituvchi, ali, soat):
    eskilar = ikki_cookie(app)
    html = oqituvchi.client.post(f"/oqituvchi/parol/{ali.id}").get_data(as_text=True)
    parol = re.search(r'class="vaqtinchalik">([^<]+)<', html)[1]
    kir(app.test_client(), parol="xato")
    for c in eskilar:
        assert kir(klient(app, c), parol=parol).status_code == 429


@pytest.mark.parametrize("amal", ["ochish", "parol"])
def test_boshqa_loginning_cookielari_saqlanadi(app, oqituvchi, ali, vali, soat, amal):
    c = app.test_client()
    kir(c, "vali")
    oqituvchi.client.post(f"/oqituvchi/{amal}/{ali.id}")
    kir(app.test_client(), "vali", "xato")
    assert kir(klient(app, qurilma(c)), "vali").status_code == 302


def test_muvaffaqiyatsiz_parol_almashtirish_bekor_qilmaydi(app, ali, cookie, soat):
    ali.client.post("/parol", data={"eski": "xato", "yangi": YANGI})
    ali.client.post("/parol", data={"eski": PAROL, "yangi": "qisqa"})
    kir(app.test_client(), parol="xato")
    assert not begona(app, cookie)


# --------------------------------------------------------------- Mijoz IP'si

SOXTA_HEADERLAR = ["X-Forwarded-For", "X-Real-IP", "Forwarded", "X-Client-IP", "Client-IP", "True-Client-IP", "X-Remote-Addr",
                   "CF-Connecting-IP", "X-Cluster-Client-IP", "X-Originating-IP", "X-Forwarded", "Forwarded-For", "Via",
                   "Remote-Addr", "Remote_Addr", "X_Forwarded_For"]


def qiymat(header, ip):
    return f"for={ip};proto=http" if header == "Forwarded" else ip


@pytest.mark.parametrize("header", SOXTA_HEADERLAR)
def test_soxta_header_ipni_ozgartirmaydi(app, ali, soat, header):
    kir(app.test_client(), parol="xato")
    for ip in ("10.9.9.9", "127.0.0.2", "10.1.1.1, 10.2.2.2"):
        assert kir(app.test_client(), headers={header: qiymat(header, ip)}).status_code == 429
    with app.app_context():
        assert [r[0] for r in core.get_db().execute("SELECT DISTINCT manba FROM login_xatolari")] == ["ip:127.0.0.1"]


@pytest.mark.parametrize("fayl", ["app.py", "core.py", *(f"modules/{p.name}" for p in (ILDIZ / "modules").glob("*.py"))])
def test_kodda_proxy_headerlariga_ishonch_yoq(fayl):
    daraxt = ast.parse((ILDIZ / fayl).read_text())
    nomlar = {n.attr for n in ast.walk(daraxt) if isinstance(n, ast.Attribute)} | {
        n.id for n in ast.walk(daraxt) if isinstance(n, ast.Name)} | {
        a.name for n in ast.walk(daraxt) if isinstance(n, (ast.Import, ast.ImportFrom)) for a in n.names}
    assert not nomlar & {"ProxyFix", "access_route"}
    assert not any(isinstance(n, ast.Constant) and str(n.value).lower().startswith(("x-forwarded", "http_x_forwarded", "x-real"))
                   for n in ast.walk(daraxt))


@pytest.fixture(params=["gunicorn", "flask"])
def server(request, tmp_path):
    """Haqiqiy server, alohida bo'sh baza: headerlarni WSGI server ham almashtirmasligi kerak."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    if request.param == "gunicorn":
        pytest.importorskip("gunicorn")
        buyruq = ["-m", "gunicorn", "-c", "gunicorn.conf.py", "-w", "2", "-b", f"127.0.0.1:{port}", "--no-control-socket", "app:app"]
    else:
        buyruq = ["-c", f"import app; app.app.run('127.0.0.1', {port}, threaded=True)"]
    # Muhitdagi "*" ham gunicorn.conf.py ni bekor qilmasin
    env = {**os.environ, "ZAIFLAB_DATA": str(tmp_path), "FORWARDED_ALLOW_IPS": "*", "PYTHONDONTWRITEBYTECODE": "1"}
    p = subprocess.Popen([sys.executable, *buyruq], cwd=ILDIZ, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(150):
            try:
                socket.create_connection(("127.0.0.1", port), 1).close()
                break
            except OSError:
                assert p.poll() is None, "server ishga tushmadi"
                time.sleep(0.1)
        yield port
    finally:
        p.terminate()
        p.wait(timeout=15)


def yubor(port, yol, headers=(), **form):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    try:
        c.request("POST", yol, urlencode(form), {"Content-Type": "application/x-www-form-urlencoded", **dict(headers)})
        r = c.getresponse()
        return r.status, r.headers, r.read().decode()
    finally:
        c.close()


def test_haqiqiy_serverda_soxta_header_bilan_chetlab_otilmaydi(server):
    assert yubor(server, "/royxat", username="ali", password=PAROL)[0] == 302
    kodlar = [yubor(server, "/kirish", username="ali", password="xato")[0]]
    time.sleep(1.1)
    kodlar.append(yubor(server, "/kirish", username="ali", password="xato")[0])  # endi 2 s
    time.sleep(2.1)
    kodlar.append(yubor(server, "/kirish", username="ali", password="xato")[0])  # endi 4 s
    assert kodlar == [200] * 3
    boshi = time.monotonic()
    for n, h in enumerate(SOXTA_HEADERLAR):
        kod, *_ = yubor(server, "/kirish", {h: qiymat(h, f"10.9.9.{n + 1}")}, username="ali", password=PAROL)
        assert kod == 429 or (kod == 400 and "_" in h), (h, kod)
    barchasi = {h: qiymat(h, "10.8.8.8") for h in SOXTA_HEADERLAR if "_" not in h}
    assert yubor(server, "/kirish", barchasi, username="ali", password=PAROL)[0] == 429
    assert time.monotonic() - boshi < 3.5, "server juda sekin: sinov kutish ichida tugamadi"


def test_haqiqiy_serverda_tanish_qurilma(server):
    yubor(server, "/royxat", username="ali", password=PAROL)
    _, h, _ = yubor(server, "/kirish", username="ali", password=PAROL)
    cookie = next(c for c in h.get_all("Set-Cookie") if c.startswith("qurilma=")).split(";")[0]
    yubor(server, "/kirish", username="ali", password="xato")
    assert yubor(server, "/kirish", username="ali", password=PAROL)[0] == 429
    assert yubor(server, "/kirish", {"Cookie": cookie}, username="ali", password=PAROL)[0] == 302
    assert yubor(server, "/kirish", {"Cookie": cookie, "X-Forwarded-For": "1.2.3.4"}, username="ali", password="xato")[0] == 200


@pytest.mark.parametrize("header, qiymati", [("X-Forwarded-Proto", "https"), ("X-Forwarded-Ssl", "on"), ("X-Forwarded-Host", "yovuz.example"),
                                             ("X-Forwarded-Prefix", "/yovuz"), ("Script-Name", "/yovuz")])
def test_haqiqiy_serverda_proxy_headerlari_manzilni_ozgartirmaydi(server, header, qiymati):
    kod, h, _ = yubor(server, "/royxat", {header: qiymati}, username="ali", password=PAROL)
    assert kod == 302 and h["Location"] == "/kirish"


def test_gunicorn_hech_qanday_proxyga_ishonmaydi():
    # Headerning o'zi ta'sirsiz bo'lgani uchun sozlamaning o'zini ham tekshiramiz
    pytest.importorskip("gunicorn")
    from gunicorn.app.wsgiapp import WSGIApplication
    kod = ("import sys; sys.argv = ['gunicorn', '-c', 'gunicorn.conf.py', 'app:app']\n"
           f"from {WSGIApplication.__module__} import WSGIApplication as W\n"
           "c = W('', prog='gunicorn').cfg\n"
           "print([x for x in c.forwarded_allow_ips if x], [x for x in c.proxy_allow_ips if x], [x for x in c.forwarder_headers if x], c.proxy_protocol)")
    r = subprocess.run([sys.executable, "-c", kod], cwd=ILDIZ, env={**os.environ, "FORWARDED_ALLOW_IPS": "*"}, capture_output=True, text=True)
    assert re.fullmatch(r"\[\] \[\] \[\] (False|off)", r.stdout.strip()), r.stdout + r.stderr
