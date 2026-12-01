"""core.load_secret_key: bir vaqtda ishga tushgan processlar bir xil kalit olishi kerak."""
import multiprocessing
import os
import stat
import threading
import time

import pytest

import core

PROCESSLAR, RAUNDLAR = 8, 40


def _process(papkalar, tosiq, navbat):
    kalitlar = []
    for papka in papkalar:
        core.DATA_DIR = papka
        tosiq.wait(timeout=30)  # hamma process aynan bir paytda boshlasin
        try:
            kalitlar.append(core.load_secret_key())
        except Exception as exc:
            kalitlar.append(repr(exc))
    navbat.put(kalitlar)


def test_parallel_processlar_bir_xil_kalit_oladi(tmp_path):
    ctx = multiprocessing.get_context("spawn")
    papkalar = [str(tmp_path / str(i)) for i in range(RAUNDLAR)]
    tosiq, navbat = ctx.Barrier(PROCESSLAR), ctx.Queue()
    processlar = [ctx.Process(target=_process, args=(papkalar, tosiq, navbat)) for _ in range(PROCESSLAR)]
    for p in processlar:
        p.start()
    natijalar = [navbat.get(timeout=60) for _ in processlar]
    for p in processlar:
        p.join(timeout=10)
        assert p.exitcode == 0
    for papka, kalitlar in zip(papkalar, zip(*natijalar)):
        assert len(set(kalitlar)) == 1, f"turli kalitlar: {set(kalitlar)}"
        with open(os.path.join(papka, "secret.key")) as f:
            assert f.read() == kalitlar[0]
        assert len(kalitlar[0]) == 64


@pytest.fixture
def kalit(tmp_path, monkeypatch):
    monkeypatch.setattr(core, "DATA_DIR", str(tmp_path))
    return tmp_path / "secret.key"


def test_mavjud_kalit_ozgarmaydi(kalit):
    kalit.write_text("mavjud-kalit\n")
    assert core.load_secret_key() == "mavjud-kalit"
    assert kalit.read_text() == "mavjud-kalit\n"


def test_fayl_faqat_egasiga_ochiq(kalit):
    core.load_secret_key()
    assert stat.S_IMODE(kalit.stat().st_mode) == 0o600


def test_bosh_fayl_toldirilishini_kutadi(kalit):
    kalit.touch()  # boshqa process yaratdi, lekin hali yozmadi
    t = threading.Thread(target=lambda: (time.sleep(0.2), kalit.write_text("kechikkan")))
    t.start()
    assert core.load_secret_key() == "kechikkan"
    t.join()


def test_bosh_qolgan_fayl_bosh_kalit_bermaydi(kalit, monkeypatch):
    monkeypatch.setattr(core.time, "sleep", lambda s: None)
    kalit.touch()
    with pytest.raises(RuntimeError, match="secret.key"):
        core.load_secret_key()


def test_env_kaliti_ustun_va_fayl_yaratilmaydi(kalit, monkeypatch):
    monkeypatch.setenv("ZAIFLAB_SECRET", "env-kalit")
    assert core.load_secret_key() == "env-kalit"
    assert not kalit.exists()
