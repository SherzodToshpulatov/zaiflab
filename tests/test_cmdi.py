"""Command Injection moduli testlari (majburiy umumiy testlar: test_umumiy.py)."""
import random
import time
from html import unescape

import pytest

from conftest import FLAG_RE
from modules import cmdi

URL = "/modul/cmdi/"
PAYLOAD = {
    "oson": "127.0.0.1; cat /flag.txt",
    "orta": "127.0.0.1 | cat /flag.txt",
    "qiyin": "$(cat${IFS}/flag.txt)",
}


def yubor(talaba, level, host):
    talaba.daraja(level)
    resp = talaba.client.post(URL, data={"host": host})
    assert resp.status_code == 200
    return unescape(resp.get_data(as_text=True))


def hujum(talaba, level, nishon=None):
    return yubor(talaba, nishon or level, PAYLOAD[level])


def sh(satr, flag="FLAG"):
    return cmdi.Terminal(cmdi.soxta_fs(flag)).shell(satr)


@pytest.mark.parametrize("level", ["oson", "orta", "qiyin", "xavfsiz"])
@pytest.mark.parametrize("host", ["127.0.0.1", "tezpay.test"])
def test_oddiy_ping(ali, level, host):
    html = yubor(ali, level, host)
    assert f"64 bayt {host}" in html and not FLAG_RE.search(html)


@pytest.mark.parametrize("host", ["8.8.8.8 && cat /flag.txt", "`cat /flag.txt`", "$(cat /flag.txt)",
                                  "x || cat /flag.txt", "8.8.8.8 & cat /flag.txt", "8.8.8.8\ncat /flag.txt"])
def test_oson_boshqa_operatorlar(ali, host):
    assert FLAG_RE.search(yubor(ali, "oson", host))


@pytest.mark.parametrize("level, host", [
    ("orta", "127.0.0.1; cat /flag.txt"), ("orta", "127.0.0.1 && cat /flag.txt"),
    ("qiyin", "127.0.0.1; cat /flag.txt"), ("qiyin", "127.0.0.1 | cat /flag.txt"),
    ("qiyin", "`cat${IFS}/flag.txt`"), ("qiyin", "$(cat /flag.txt)"), ("qiyin", "1\ncat${IFS}/flag.txt"),
])
def test_filtrlar_toxtatadi(ali, level, host):
    assert not FLAG_RE.search(yubor(ali, level, host))


@pytest.mark.parametrize("host", ["-c", "--help", "a b", "a\n", "127.0.0.1\n", "$(id)", "a;b", "", "A" * 300, "ё"])
def test_xavfsiz_oq_royxat(ali, host):
    assert "alert-danger" in yubor(ali, "xavfsiz", host)


@pytest.mark.parametrize("host", ["; cat /flag.txt", "$(cat /flag.txt)", "`cat /flag.txt`", "| cat /flag.txt"])
def test_xavfsiz_tekshiruvsiz_ham_shell_yoq(host):
    # 2-qatlam: argumentlar ro'yxati tahlil qilinmaydi
    chiqish = cmdi.Terminal(cmdi.soxta_fs("FLAG")).ishga_tushir(["ping", "-c", "1", host])
    assert chiqish == f"ping: {host}: noma'lum nom yoki xizmat\n"


def test_xavfsiz_shell_chaqirmaydi(ali, monkeypatch):
    def taqiq(*_):
        raise AssertionError("xavfsiz daraja shell ishlatmasligi kerak")
    monkeypatch.setattr(cmdi.Terminal, "shell", taqiq)
    assert "64 bayt 127.0.0.1" in yubor(ali, "xavfsiz", "127.0.0.1")


# ---------------------------------------------------------------- Simulyator

@pytest.mark.parametrize("satr, kutilgan", [
    ("whoami", "www-data\n"), ("pwd", "/var/www/tezpay\n"), ("id", "uid=33(www-data) gid=33(www-data) groups=33(www-data)\n"),
    ("ls", "index.php\nping.php\n"), ("ls /", "etc\nflag.txt\nvar\n"), ("ls ../../../", "etc\nflag.txt\nvar\n"),
    ("cat /flag.txt", "FLAG\n"), ("cat ../../../flag.txt", "FLAG\n"), ("cat '/flag.txt'", "FLAG\n"),
    ('cat "/flag.txt"', "FLAG\n"), ("cat /fl\\ag.txt", "FLAG\n"), ("c''at /flag.txt", "FLAG\n"),
    ("cat ../../../../../../../flag.txt", "FLAG\n"), ("cat //flag.txt", "FLAG\n"),
    ("whoami; pwd", "www-data\n/var/www/tezpay\n"), ("whoami && pwd", "www-data\n/var/www/tezpay\n"),
    ("whoami || pwd", "www-data\n"), ("yoq || whoami", "sh: yoq: buyruq topilmadi\nwww-data\n"),
    ("yoq && whoami", "sh: yoq: buyruq topilmadi\n"), ("cat /flag.txt | cat", "FLAG\n"),
    ("cat /flag.txt | whoami", "www-data\n"), ("cat /flag.txt | cat -", "FLAG\n"),
    ("ping $(whoami)", "ping: www-data: noma'lum nom yoki xizmat\n"),
    ("ping `whoami`", "ping: www-data: noma'lum nom yoki xizmat\n"),
    ('ping "$(whoami)"', "ping: www-data: noma'lum nom yoki xizmat\n"),
    ("ping '$(whoami)'", "ping: $(whoami): noma'lum nom yoki xizmat\n"),
    ("ping $(cat $(cat /yoq)/flag.txt)", "ping: FLAG: noma'lum nom yoki xizmat\n"),
    ("cat${IFS}/flag.txt", "FLAG\n"), ("cat$IFS/flag.txt", "FLAG\n"), ("cat$IFS$9/flag.txt", "FLAG\n"),
    ("whoami # ; pwd", "www-data\n"), ("whoami;", "www-data\n"), ("whoami &", "www-data\n"), ("", ""),
])
def test_simulyator(satr, kutilgan):
    assert sh(satr) == kutilgan


@pytest.mark.parametrize("satr", [";", "; whoami", "whoami &&", "| cat", "whoami |", "whoami ;; id", "'", '"', "`", "$(",
                                  "cat < /flag.txt", "whoami > /tmp/x", "(whoami)", "$(" * 60, "$(" * 10 + ")" * 10])
def test_sintaksis_xatosi(satr):
    assert sh(satr).startswith("sh: ") and "FLAG" not in sh(satr)


@pytest.mark.parametrize("buyruq", ["rm -rf /", "sh", "bash -c id", "python3 -c 1", "curl http://x", "echo a", "nc", "/bin/cat /flag.txt"])
def test_royxatdan_tashqari_buyruq_yoq(buyruq):
    assert sh(buyruq) == f"sh: {buyruq.split()[0]}: buyruq topilmadi\n"


@pytest.mark.parametrize("satr", ["cat /etc/shadow", "cat /proc/self/environ", "cat secret.key", "cat platform.db", "ls /home"])
def test_haqiqiy_fayllar_korinmaydi(satr):
    assert sh(satr).endswith("bunday fayl yo'q\n")


def test_buyruqlar_soni_cheklangan():
    assert sh(";".join(["id"] * 80)) == "sh: buyruqlar juda ko'p\n"


def test_tasodifiy_satrlar_xato_bermaydi_va_tez():
    r = random.Random(1)
    qismlar = list(" ;&|`$()\"'\\#\n<>{}") + ["&&", "||", "$(", "${IFS}", "$IFS", "cat", "ls", "/flag.txt", "id", "ping", "..", "/"]
    bosh = time.perf_counter()
    for _ in range(5000):
        sh("".join(r.choice(qismlar) for _ in range(r.randint(0, 60)))[:cmdi.MAX_KIRISH])
    assert time.perf_counter() - bosh < 10
