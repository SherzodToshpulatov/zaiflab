"""JWT moduli testlari (majburiy umumiy testlar: test_umumiy.py).

Hujumlar talaba yozadigandek, moduldan mustaqil amalga oshiriladi: faqat stdlib.
"""
import ast
import base64
import hashlib
import hmac
import json
import re
import time
from html import unescape
from pathlib import Path

import pytest

import core
from conftest import FLAG_RE
from modules import jwt

URL = "/modul/jwt/"
BARCHASI = ["oson", "orta", "qiyin", "xavfsiz"]
ADMIN = {"sub": "talaba", "rol": "admin", "exp": int(time.time()) + 3000}


def b64(x):
    return base64.urlsafe_b64encode(x).rstrip(b"=").decode()


def yasa(header, payload, kalit=None):
    matn = b64(json.dumps(header).encode()) + "." + b64(json.dumps(payload).encode())
    return matn + "." + (b64(hmac.new(kalit, matn.encode(), "sha256").digest()) if kalit is not None else "")


def oz_tokeni(talaba, level):
    talaba.daraja(level)
    return re.search(r'<pre class="code token">([^<]+)</pre>', talaba.client.get(URL).get_data(as_text=True)).group(1)


def qismlar(token):
    return [json.loads(base64.urlsafe_b64decode(q + "==")) for q in token.split(".")[:2]]


def sirni_top(token):
    matn, _, s = token.rpartition(".")
    for sir in (Path(core.BASE_DIR) / "static/jwt/sirlar.txt").read_text().split():
        if b64(hmac.new(sir.encode(), matn.encode(), hashlib.sha256).digest()) == s:
            return sir


def hujum_tokeni(talaba, level):
    if level == "oson":
        return yasa({"alg": "none", "typ": "JWT"}, ADMIN)
    if level == "orta":
        return yasa({"alg": "HS256"}, ADMIN, sirni_top(oz_tokeni(talaba, "orta")).encode())
    return yasa({"alg": "HS256", "kid": "../dev/null"}, ADMIN, b"")


def yubor(talaba, level, token):
    talaba.daraja(level)
    resp = talaba.client.post(URL, data={"token": token})
    assert resp.status_code == 200
    return unescape(resp.get_data(as_text=True))


def hujum(talaba, level, nishon=None):
    return yubor(talaba, nishon or level, hujum_tokeni(talaba, level))


def api(talaba, level, token):
    talaba.daraja(level)
    return talaba.client.get(URL + "api/men", headers={"Authorization": f"Bearer {token}"})


@pytest.mark.parametrize("level", BARCHASI)
def test_oz_tokeni_ishlaydi_lekin_flag_bermaydi(ali, level):
    resp = api(ali, level, oz_tokeni(ali, level))
    assert resp.status_code == 200 and resp.get_json() == {"foydalanuvchi": "talaba", "rol": "talaba"}


@pytest.mark.parametrize("level", ["oson", "orta", "qiyin"])
def test_api_orqali_hujum(ali, level):
    assert api(ali, level, hujum_tokeni(ali, level)).get_json()["flag"] == ali.flag(level, "jwt")


@pytest.mark.parametrize("level", BARCHASI)
def test_ozgartirilgan_payload_rad_etiladi(ali, level):
    token = oz_tokeni(ali, level)
    header, _ = qismlar(token)
    soxta = yasa(header, ADMIN).rstrip(".") + "." + token.split(".")[2]
    resp = api(ali, level, soxta)
    assert resp.status_code == 401 and resp.get_json() == {"xato": "Imzo noto'g'ri."}


@pytest.mark.parametrize("alg", ["none", "None", "NONE", "nOnE"])
def test_none_faqat_oson_darajada(ali, alg):
    token = yasa({"alg": alg}, ADMIN)
    assert "flag" in api(ali, "oson", token).get_json()
    for level in ("orta", "qiyin", "xavfsiz"):
        assert api(ali, level, token).status_code == 401


def test_qiyin_kid_bilan_boshqa_malum_fayl(ali):
    robots = b"User-agent: *\nDisallow: /admin\n"
    token = yasa({"alg": "HS256", "kid": "../sayt/robots.txt"}, ADMIN, robots)
    assert "flag" in api(ali, "qiyin", token).get_json()


@pytest.mark.parametrize("kid", ["../../../etc/passwd", "yoq", "", None, 5, [], "../secret.key", "\x00", "asosiy.key"])
def test_qiyin_notogri_kid(ali, kid):
    assert api(ali, "qiyin", yasa({"alg": "HS256", "kid": kid}, ADMIN, b"")).status_code == 401


def test_orta_sir_lugatda_boshqa_darajalarda_yoq(ali):
    assert sirni_top(oz_tokeni(ali, "orta"))
    for level in ("oson", "qiyin", "xavfsiz"):
        assert sirni_top(oz_tokeni(ali, level)) is None


def test_orta_turli_talabalarga_turli_sir(app):
    with app.app_context():
        assert len({jwt.kuchsiz_sir(i) for i in range(50)}) > 15


@pytest.mark.parametrize("header", [
    {"alg": "none"}, {"alg": "HS256"}, {"alg": "HS256", "kid": "../dev/null"}, {"alg": "HS512"}, {"alg": "RS256"}, {"alg": ["HS256"]},
    {"alg": None}, {}, {"alg": "hs256"},
])
@pytest.mark.parametrize("kalit", [None, b"", b"secret"])
def test_xavfsiz_boshqa_variantlar(ali, header, kalit):
    assert api(ali, "xavfsiz", yasa(header, ADMIN, kalit)).status_code == 401


def xavfsiz_kalit(talaba):
    with talaba.app.app_context():
        return jwt.kalit_fayllari(talaba.id, "xavfsiz")[jwt.ASOSIY]


@pytest.mark.parametrize("exp", [0, int(time.time()) - 1, None, "9999999999", 9e18, True, [], {}])
def test_xavfsiz_exp_majburiy(ali, exp):
    payload = {"sub": "talaba", "rol": "talaba"} | ({"exp": exp} if exp is not None else {})
    assert api(ali, "xavfsiz", yasa({"alg": "HS256"}, payload, xavfsiz_kalit(ali))).status_code == 401


def test_xavfsiz_kalit_kuchli_va_kid_etiborga_olinmaydi(ali, vali):
    assert len(xavfsiz_kalit(ali)) == 32 and xavfsiz_kalit(ali) != xavfsiz_kalit(vali)
    token = yasa({"alg": "HS256", "kid": "../dev/null"}, ADMIN, xavfsiz_kalit(ali))
    assert api(ali, "xavfsiz", token).get_json() == {"foydalanuvchi": "talaba", "rol": "admin"}


def test_bir_daraja_tokeni_boshqasida_ishlamaydi(ali, vali):
    for a in BARCHASI:
        token = oz_tokeni(ali, a)
        for b in BARCHASI:
            assert (api(ali, b, token).status_code == 200) == (a == b)
    assert api(vali, "xavfsiz", oz_tokeni(ali, "xavfsiz")).status_code == 401


@pytest.mark.parametrize("token", [
    "", ".", "..", "...", "a.b.c", "ё.ё.ё", "e30.e30", "e30.e30.", "W10.W10.", "bnVsbA.bnVsbA.", "\x00.\x00.\x00", "=.=.=", "a" * 50_000,
    b64(b"[" * 1400) + ".e30.", b64(b'{"alg":"none"}') + "." + b64(b"1" * 1400) + ".", b64(b"\xff\xfe") + ".e30.", "e30.e30.ё",
    yasa({"alg": "HS256"}, ADMIN) + "ё", yasa({"alg": "none"}, {"rol": ["admin"]}), yasa({"alg": "none"}, {"rol": {"a": 1}}),
])
def test_buzuq_token_500_va_flag_bermaydi(ali, token):
    for level in BARCHASI:
        assert not FLAG_RE.search(yubor(ali, level, token))


def test_bearer_headersiz(ali):
    for h in ({}, {"Authorization": "Basic x"}, {"Authorization": "Bearer"}):
        assert ali.client.get(URL + "api/men", headers=h).status_code == 401


def test_platforma_kaliti_oshkor_bolmaydi(ali):
    kalit = ali.app.config["SECRET_KEY"].encode()
    with ali.app.app_context():
        for level in BARCHASI:
            assert kalit not in jwt.kalit_fayllari(ali.id, level).values()
    for level in BARCHASI:
        assert api(ali, level, yasa({"alg": "HS256"}, ADMIN, kalit)).status_code == 401


def test_faqat_standart_kutubxona():
    daraxt = ast.parse(Path(jwt.__file__).read_text())
    importlar = {n.name for x in ast.walk(daraxt) if isinstance(x, ast.Import) for n in x.names}
    importlar |= {x.module for x in ast.walk(daraxt) if isinstance(x, ast.ImportFrom)}
    assert importlar == {"base64", "hashlib", "hmac", "inspect", "json", "os", "posixpath", "time", "flask", "core"}


def test_manba_kodda_mexanizm_korinadi(ali):
    html = ali.client.get(URL).get_data(as_text=True)
    for nom in ("def b64url(", "def imzo(", "def yarat(", "def ajrat("):
        assert nom in html
