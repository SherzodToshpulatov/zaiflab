"""Simulyatsion modullar (cmdi, path, ssrf, jwt) uchun majburiy testlar va izolyatsiya.

Izolyatsiya Python audit hook bilan tekshiriladi: hujum paytida interpretator process
yaratsa, tarmoqqa chiqsa yoki begona fayl ochsa, test yiqiladi.
"""
import ast
import os
import socket
import subprocess
import sys
from pathlib import Path

import pytest

import core
import test_cmdi
import test_jwt
import test_path
import test_ssrf
from conftest import FLAG_RE, _TMP
from modules import MODULES

MODULLAR = {"cmdi": test_cmdi, "path": test_path, "ssrf": test_ssrf, "jwt": test_jwt}
OWASP = {"cmdi": "A03: Injection", "path": "A01: Broken Access Control",
         "ssrf": "A10: Server-Side Request Forgery", "jwt": "A02: Cryptographic Failures"}
TAQIQ = ("subprocess.", "os.system", "os.exec", "os.posix_spawn", "os.spawn", "os.fork", "os.forkpty", "pty.", "socket.",
         "urllib.", "http.", "ctypes.", "shutil.", "os.remove", "os.rename", "os.listdir", "os.scandir", "os.mkdir")

har_modul = pytest.mark.parametrize("slug", MODULLAR)
har_daraja = pytest.mark.parametrize("level", core.SOLVABLE_LEVELS)

_yozuv = None


def _hook(hodisa, args):
    if _yozuv is None:
        return
    if hodisa == "open":
        _yozuv.append((hodisa, str(args[0])))
    elif hodisa.startswith(TAQIQ):
        _yozuv.append((hodisa, repr(args)[:200]))


sys.addaudithook(_hook)


class Kuzatuv:
    def __enter__(self):
        global _yozuv
        self.hodisalar = _yozuv = []
        return self

    def __exit__(self, *_):
        global _yozuv
        _yozuv = None

    def buzilishlar(self):
        ildiz = Path(core.BASE_DIR)
        # Platformaning o'ziga kerak o'qishlar: shablonlar, manba kod (inspect), kutubxonalar
        ruxsat = [str(ildiz / "templates"), str(ildiz / "modules"), str(ildiz / "app.py"), str(ildiz / "core.py"),
                  str(ildiz / "static"), str(ildiz / "tests"), sys.prefix, sys.base_prefix + "/lib", _TMP.name]
        return [(h, a) for h, a in self.hodisalar
                if h != "open" or not (a.startswith(tuple(ruxsat)) and not a.endswith("secret.key"))]


# --------------------------------------------------------- Majburiy testlar

@har_modul
@har_daraja
def test_hujum_flagni_chiqaradi(ali, slug, level):
    assert FLAG_RE.findall(MODULLAR[slug].hujum(ali, level)) == [ali.flag(level, slug)]


@har_modul
@har_daraja
def test_xavfsiz_darajada_hujum_ishlamaydi(ali, slug, level):
    html = MODULLAR[slug].hujum(ali, level, nishon="xavfsiz")
    assert not FLAG_RE.search(html)
    assert "MAXFIY HUJJAT" not in html and "admin paneli" not in html


@har_modul
@har_daraja
def test_xavfsiz_darajada_flag_bolganda_ham_chiqmaydi(ali, slug, level, monkeypatch):
    # Xavfsiz darajada flag umuman yo'q; himoyaning o'zini sinash uchun uni ataylab joylaymiz
    monkeypatch.setattr(core, "SOLVABLE_LEVELS", ["oson", "orta", "qiyin", "xavfsiz"])
    assert not FLAG_RE.search(MODULLAR[slug].hujum(ali, level, nishon="xavfsiz"))


@har_modul
@har_daraja
def test_olingan_flag_solves_jadvaliga_yoziladi(ali, slug, level):
    flag = FLAG_RE.search(MODULLAR[slug].hujum(ali, level)).group()
    assert "To'g'ri!" in ali.topshir(flag, slug)
    with ali.app.app_context():
        rows = core.get_db().execute("SELECT user_id, module, level FROM solves").fetchall()
    assert [tuple(r) for r in rows] == [(ali.id, slug, level)]


@har_modul
@har_daraja
def test_boshqa_talabaning_flagi_qabul_qilinmaydi(ali, vali, slug, level):
    flag = FLAG_RE.search(MODULLAR[slug].hujum(ali, level)).group()
    assert "Flag noto'g'ri" in vali.topshir(flag, slug)
    assert vali.yechilgan(slug) == ali.yechilgan(slug) == set()


@har_modul
@pytest.mark.parametrize("level", list(core.LEVELS))
def test_sahifada_nazariya_maslahat_va_manba_kod_bor(ali, slug, level):
    ali.daraja(level)
    html = ali.client.get(f"/modul/{slug}/").get_data(as_text=True)
    assert OWASP[slug] in html and not FLAG_RE.search(html)
    assert 3 <= html.count("-maslahatni ochish") <= 4
    assert f"def daraja_{level}(" in html


@pytest.mark.parametrize("yol", ["cmdi/", "path/", "ssrf/", "jwt/", "jwt/api/men"])
def test_kirmagan_foydalanuvchi_login_sahifasiga_yonaltiriladi(app, yol):
    resp = app.test_client().get("/modul/" + yol)
    assert resp.status_code == 302 and resp.headers["Location"].endswith("/kirish")


@har_modul
def test_chiqish_html_sifatida_bajarilmaydi(ali, slug):
    x = "<script>alert(1)</script>"
    for level in core.LEVELS:
        ali.daraja(level)
        for resp in (ali.client.post(f"/modul/{slug}/", data={"host": x, "url": x, "token": x}) if slug != "path"
                     else ali.client.get("/modul/path/", query_string={"fayl": x}),):
            assert x not in resp.get_data(as_text=True)


def test_barcha_modullar_faol_va_bosh_sahifada(ali):
    assert len(MODULES) == 10 and all(m["active"] for m in MODULES)
    html = ali.client.get("/").get_data(as_text=True)
    for m in MODULES:
        assert f'href="/modul/{m["slug"]}/"' in html
        assert ali.client.get(f'/modul/{m["slug"]}/').status_code == 200


def test_oqituvchi_panelida_barcha_modullar(oqituvchi, ali):
    html = oqituvchi.client.get("/oqituvchi").get_data(as_text=True)
    assert all(f"<th>{m['title']}</th>" in html for m in MODULES)


# -------------------------------------------------------------- Izolyatsiya

def test_kuzatuv_ozi_ishlaydi():
    """Detektor haqiqatan ushlaydimi? Aks holda quyidagi testlar hech narsani isbotlamaydi."""
    with Kuzatuv() as k:
        subprocess.run([sys.executable, "-c", ""])
        socket.socket().close()
        open("/etc/hostname").close()
        os.listdir("/")
    nomlar = {h for h, _ in k.buzilishlar()}
    assert {"subprocess.Popen", "open", "os.listdir"} <= nomlar and any(n.startswith("socket.") for n in nomlar)


@har_modul
@pytest.mark.parametrize("nishon", list(core.LEVELS))
def test_hujum_paytida_tizimga_tegilmaydi(ali, slug, nishon):
    m = MODULLAR[slug]
    with Kuzatuv() as k:
        for level in core.SOLVABLE_LEVELS:
            m.hujum(ali, level, nishon=nishon)
    assert k.buzilishlar() == []


@pytest.mark.parametrize("host", ["; rm -rf /tmp/x", "; curl http://example.com", "$(sh -c id)", "; cat /etc/shadow", "| nc -l 1"])
def test_cmdi_xavfli_buyruqlar_tizimga_tegmaydi(ali, host):
    with Kuzatuv() as k:
        test_cmdi.yubor(ali, "oson", host)
    assert k.buzilishlar() == []


@pytest.mark.parametrize("url", ["http://example.com/", "http://8.8.8.8/", "http://127.0.0.1:5000/", "http://169.254.169.254/",
                                 "file:///etc/passwd"])
def test_ssrf_tarmoqqa_chiqmaydi(ali, url):
    with Kuzatuv() as k:
        test_ssrf.yubor(ali, "oson", url)
    assert k.buzilishlar() == []


@pytest.mark.parametrize("fayl", ["../" * 30 + "etc/shadow", "../" * 30 + "etc/passwd", "../../../data/secret.key"])
def test_path_haqiqiy_fayl_ochmaydi(ali, fayl):
    with Kuzatuv() as k:
        test_path.och(ali, "oson", fayl)
    assert k.buzilishlar() == []


@pytest.mark.parametrize("fayl", sorted((Path(core.BASE_DIR) / "modules").glob("*.py")), ids=lambda p: p.name)
def test_modul_kodida_xavfli_chaqiruv_yoq(fayl):
    importlar, chaqiruvlar = set(), set()
    for x in ast.walk(ast.parse(fayl.read_text())):
        if isinstance(x, ast.Import):
            importlar |= {n.name for n in x.names}
        elif isinstance(x, ast.ImportFrom) and x.module:
            importlar.add(x.module)
        elif isinstance(x, ast.Call):
            chaqiruvlar.add(ast.unparse(x.func))
    assert not importlar & {"subprocess", "socket", "pty", "ctypes", "http.client", "urllib.request", "requests", "pickle",
                            "multiprocessing", "importlib", "asyncio"}
    assert not chaqiruvlar & {"eval", "exec", "compile", "__import__", "os.system", "os.popen", "os.fork", "os.execv"}
    if fayl.stem in ("cmdi", "path", "ssrf"):
        assert "open" not in chaqiruvlar and "os" not in importlar


@har_modul
def test_platform_db_va_diskka_yozmaydi(ali, slug):
    for level in core.LEVELS:
        ali.daraja(level)
    baza, fayllar = Path(core.DB_PATH).read_bytes(), set(Path(core.DATA_DIR).rglob("*"))
    for level in core.SOLVABLE_LEVELS:
        MODULLAR[slug].hujum(ali, level)
    assert Path(core.DB_PATH).read_bytes() == baza
    assert set(Path(core.DATA_DIR).rglob("*")) == fayllar
