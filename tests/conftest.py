"""Umumiy fixture'lar.

core.py DATA_DIR ni import paytida o'qiydi, shuning uchun ZAIFLAB_DATA
`app`/`core` import qilinishidan OLDIN vaqtinchalik papkaga yo'naltiriladi.
"""
import os
import re
import shutil
import sys
import tempfile
from html import unescape
from pathlib import Path

_TMP = tempfile.TemporaryDirectory(prefix="zaiflab-test-")
os.environ["ZAIFLAB_DATA"] = _TMP.name
os.environ.pop("ZAIFLAB_SECRET", None)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest  # noqa: E402

import app as app_module  # noqa: E402
import core  # noqa: E402

PAROL = "maxfiy123"
FLAG_RE = re.compile(r"ZAIF\{[0-9a-f]{16}\}")


class Foydalanuvchi:
    """Ro'yxatdan o'tib, tizimga kirgan foydalanuvchi va uning test klienti."""

    def __init__(self, app, username):
        self.app = app
        self.username = username
        self.client = app.test_client()
        form = {"username": username, "password": PAROL}
        resp = self.client.post("/royxat", data=form)
        assert resp.status_code == 302, f"{username} ro'yxatdan o'ta olmadi"
        self.client.post("/kirish", data=form)
        with self.client.session_transaction() as s:
            self.id = s["user_id"]
            self.is_teacher = s["is_teacher"]

    def daraja(self, level):
        self.client.post("/daraja", data={"level": level})
        with self.client.session_transaction() as s:
            assert s["level"] == level

    def hujum(self, level, form, slug="sqli"):
        """Darajani tanlab, formani yuboradi. HTML belgilari ochilgan sahifani qaytaradi."""
        self.daraja(level)
        resp = self.client.post(f"/modul/{slug}/", data=form)
        assert resp.status_code == 200
        return unescape(resp.get_data(as_text=True))

    def flag(self, level, slug="sqli"):
        with self.app.app_context():
            return core.make_flag(self.id, slug, level)

    def topshir(self, flag, slug="sqli"):
        resp = self.client.post(
            "/flag", data={"module": slug, "flag": flag}, follow_redirects=True
        )
        assert resp.status_code == 200
        return unescape(resp.get_data(as_text=True))

    def yechilgan(self, slug="sqli"):
        with self.app.app_context():
            return core.solved_levels(self.id, slug)


@pytest.fixture
def app():
    """Har bir testga yangi, bo'sh platforma bazasi."""
    db = Path(core.DB_PATH)
    assert Path(_TMP.name) in db.parents, "Testlar haqiqiy bazaga tegmasligi kerak!"
    db.unlink(missing_ok=True)
    for lab in db.parent.glob("lab_*.db*"):  # modullarning alohida bazalari
        lab.unlink()
    shutil.rmtree(db.parent / "lab_upload", ignore_errors=True)
    core.init_db()
    app_module.app.config["TESTING"] = True
    return app_module.app


class Soat:
    """Login kechiktirishi uchun qo'lda suriladigan soat."""

    def __init__(self):
        self.vaqt = 1_800_000_000.0

    def otkaz(self, soniya):
        self.vaqt += soniya


@pytest.fixture
def soat(app, monkeypatch):
    s = Soat()
    monkeypatch.setattr(core, "hozir", lambda: s.vaqt)
    return s


@pytest.fixture
def oqituvchi(app):
    """Birinchi ro'yxatdan o'tgan foydalanuvchi o'qituvchi bo'ladi."""
    return Foydalanuvchi(app, "ustoz")


@pytest.fixture
def talabalar(oqituvchi, app):
    """Ro'yxatdan o'tgan ikki talaba: (ali, vali)."""
    return Foydalanuvchi(app, "ali"), Foydalanuvchi(app, "vali")


@pytest.fixture
def ali(talabalar):
    return talabalar[0]


@pytest.fixture
def vali(talabalar):
    return talabalar[1]
