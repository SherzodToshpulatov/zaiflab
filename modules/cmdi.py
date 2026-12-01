"""Command Injection laboratoriyasi — TezPay admin "ping" vositasi.

Izolyatsiya: haqiqiy shell YO'Q. Terminal klassi buyruq satrini o'zi tahlil qiladi va faqat
ping, ls, cat, whoami, id, pwd ni xotiradagi soxta fayl tizimida taqlid qiladi. Process
yaratilmaydi, tarmoqqa chiqilmaydi, haqiqiy fayl o'qilmaydi. Uzunlik, chuqurlik va
buyruqlar soni cheklangan.
"""
import inspect
import ipaddress
import posixpath
import re

from flask import Blueprint, render_template, request, session

import core

bp = Blueprint("cmdi", __name__, url_prefix="/modul/cmdi")
MODULE = "cmdi"

MAX_KIRISH = 200
MAX_CHUQURLIK = 5
MAX_BUYRUQ = 50
MAX_CHIQISH = 4000
CWD = "/var/www/tezpay"
HOSTLAR = {"localhost", "tezpay.test", "bozoruz.test"}


def soxta_fs(flag):
    return {
        "/flag.txt": flag + "\n",
        "/etc/passwd": "root:x:0:0:root:/root:/bin/sh\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\n",
        "/etc/hostname": "tezpay-admin\n",
        f"{CWD}/index.php": "<?php /* TezPay admin paneli */ ?>\n",
        f"{CWD}/ping.php": "<?php system('ping -c 1 ' . $_POST['host']); ?>\n",
    }


# ---------------------------------------------------------------- Simulyator

class ShellXato(Exception):
    pass


class Terminal:
    """Shell'ning kichik qismi: ; && || & | '...' "..." \\ `...` $(...) ${IFS} va # izoh."""

    def __init__(self, fs):
        self.fs = fs
        self.soni = 0

    def shell(self, satr):
        """system() o'rnida: butun satrni shell kabi tahlil qilib bajaradi."""
        try:
            chiqish = self._bajar(satr[:MAX_KIRISH + 50], 0)[0]
        except ShellXato as exc:
            chiqish = f"sh: {exc}\n"
        return chiqish[:MAX_CHIQISH]

    def ishga_tushir(self, argv):
        """subprocess.run([...]) o'rnida: shell yo'q, argumentlar tahlil qilinmaydi."""
        out, err, _ = self._buyruq(list(argv), "")
        return (out + err)[:MAX_CHIQISH]

    # --- tahlil
    def _bajar(self, satr, chuqurlik, stderr=True):
        if chuqurlik > MAX_CHUQURLIK:
            raise ShellXato("juda chuqur ichma-ichlik")
        chiqish, kod = [], 0
        oldingi, quvur = ";", [[]]
        for tur, qiymat in self._tokenlar(satr, chuqurlik) + [("op", None)]:
            if tur == "soz":
                quvur[-1].append(qiymat)
                continue
            if qiymat == "|":
                if not quvur[-1]:
                    raise ShellXato("sintaksis xatosi: '|'")
                quvur.append([])
                continue
            if quvur == [[]]:
                if qiymat in (None, "\n") and oldingi in (";", "&", "\n"):
                    continue
                raise ShellXato(f"sintaksis xatosi: '{qiymat or 'satr oxiri'}'")
            if not quvur[-1]:
                raise ShellXato("sintaksis xatosi: '|'")
            if oldingi in (";", "&", "\n") or (oldingi == "&&") == (kod == 0):
                stdin = ""
                for argv in quvur:
                    stdin, err, kod = self._buyruq(argv, stdin)
                    if stderr:
                        chiqish.append(err)
                chiqish.append(stdin)
            oldingi, quvur = qiymat, [[]]
        return "".join(chiqish), kod

    def _tokenlar(self, s, chuqurlik):
        tokenlar, soz, i = [], None, 0

        def tugat():
            nonlocal soz
            if soz is not None:
                tokenlar.append(("soz", soz))
            soz = None

        while i < len(s):
            c = s[i]
            if c in " \t\r":
                tugat()
                i += 1
            elif s[i:i + 2] in ("&&", "||"):
                tugat()
                tokenlar.append(("op", s[i:i + 2]))
                i += 2
            elif c in ";|&\n":
                tugat()
                tokenlar.append(("op", c))
                i += 1
            elif c == "#" and soz is None:
                oxir = s.find("\n", i)
                i = len(s) if oxir < 0 else oxir
            elif c in "<>()":
                raise ShellXato(f"sintaksis xatosi: '{c}'")
            elif c == "'":
                oxir = self._yopilish(s, "'", i + 1)
                soz = (soz or "") + s[i + 1:oxir]
                i = oxir + 1
            elif c == "\\":
                soz = (soz or "") + s[i + 1:i + 2]
                i += 2
            elif c == '"':
                soz = soz or ""
                i += 1
                while s[i:i + 1] != '"':
                    if i >= len(s):
                        raise ShellXato("yopilmagan qo'shtirnoq")
                    if s[i] == "\\" and s[i + 1:i + 2] in ('"', "\\", "$", "`"):
                        soz += s[i + 1]
                        i += 2
                    elif s[i] in "$`":
                        matn, i = self._kengaytma(s, i, chuqurlik)
                        soz += matn
                    else:
                        soz += s[i]
                        i += 1
                i += 1
            elif c in "$`":
                # Qo'shtirnoqsiz natija bo'sh joylar bo'yicha so'zlarga bo'linadi
                matn, i = self._kengaytma(s, i, chuqurlik)
                if matn[:1].isspace():
                    tugat()
                for n, qism in enumerate(matn.split()):
                    if n:
                        tugat()
                    soz = (soz or "") + qism
                if matn[-1:].isspace():
                    tugat()
            else:
                soz = (soz or "") + c
                i += 1
        tugat()
        return tokenlar

    @staticmethod
    def _yopilish(s, belgi, i):
        oxir = s.find(belgi, i)
        if oxir < 0:
            raise ShellXato(f"yopilmagan {belgi}")
        return oxir

    def _kengaytma(self, s, i, chuqurlik):
        """s[i] dagi `...`, $(...), ${NOM} yoki $NOM. (matn, keyingi indeks) qaytaradi."""
        if s[i] == "`":
            oxir = self._yopilish(s, "`", i + 1)
            return self._ichki(s[i + 1:oxir], chuqurlik), oxir + 1
        if s[i:i + 2] == "$(":
            ochiq, j = 1, i + 2
            while j < len(s) and ochiq:
                ochiq += (s[j] == "(") - (s[j] == ")")
                j += 1
            if ochiq:
                raise ShellXato("yopilmagan $(")
            return self._ichki(s[i + 2:j - 1], chuqurlik), j
        m = re.compile(r"\$(?:\{(\w+)\}|([0-9]|[A-Za-z_]\w*))").match(s, i)
        if m:
            return (" " if (m[1] or m[2]) == "IFS" else ""), m.end()
        return "$", i + 1

    def _ichki(self, satr, chuqurlik):
        return self._bajar(satr, chuqurlik + 1, stderr=False)[0].rstrip("\n")

    # --- soxta buyruqlar: (stdout, stderr, kod)
    def _buyruq(self, argv, stdin):
        self.soni += 1
        if self.soni > MAX_BUYRUQ:
            raise ShellXato("buyruqlar juda ko'p")
        nom, args = argv[0], argv[1:]
        f = {"ping": self._ping, "ls": self._ls, "cat": self._cat,
             "whoami": lambda a, s: ("www-data\n", "", 0),
             "id": lambda a, s: ("uid=33(www-data) gid=33(www-data) groups=33(www-data)\n", "", 0),
             "pwd": lambda a, s: (CWD + "\n", "", 0)}.get(nom)
        return f(args, stdin) if f else ("", f"sh: {nom}: buyruq topilmadi\n", 127)

    @staticmethod
    def _yol(nom):
        yol = posixpath.normpath(posixpath.join(CWD, nom))
        return "/" + yol.lstrip("/")

    def _ping(self, args, stdin):
        args = [a for n, a in enumerate(args) if not a.startswith("-") and (n == 0 or args[n - 1] != "-c")]
        if not args:
            return "", "ping: manzil ko'rsatilmagan\n", 2
        host = args[-1]
        if host not in HOSTLAR and not re.fullmatch(r"[0-9]{1,3}(\.[0-9]{1,3}){3}", host):
            return "", f"ping: {host}: noma'lum nom yoki xizmat\n", 2
        return f"PING {host}: 56 bayt ma'lumot\n64 bayt {host}: icmp_seq=1 ttl=64 vaqt=0.04 ms\n", "", 0

    def _ls(self, args, stdin):
        out, err, kod = "", "", 0
        for nom in [a for a in args if not a.startswith("-")] or ["."]:
            yol = self._yol(nom)
            old = yol.rstrip("/") + "/"
            if yol in self.fs:
                out += nom + "\n"
            elif any(f.startswith(old) for f in self.fs):
                out += "".join(n + "\n" for n in sorted({f[len(old):].split("/")[0]
                                                        for f in self.fs if f.startswith(old)}))
            else:
                err, kod = err + f"ls: {nom}: bunday fayl yo'q\n", 2
        return out, err, kod

    def _cat(self, args, stdin):
        if not args:
            return stdin, "", 0
        out, err, kod = "", "", 0
        for nom in args:
            yol = self._yol(nom)
            if nom == "-":
                out += stdin
            elif yol in self.fs:
                out += self.fs[yol]
            else:
                err, kod = err + f"cat: {nom}: bunday fayl yo'q\n", 1
        return out, err, kod


# ---------------------------------------------------------------- Darajalar
# Har bir funksiya talabaga "Manba kodni ko'rish" tugmasi orqali ko'rsatiladi.
# terminal.shell(satr) ≈ system(satr); terminal.ishga_tushir([...]) ≈ subprocess.run([...])

def daraja_oson(terminal, form):
    host = form.get("host", "")
    return terminal.shell("ping -c 1 " + host)


def daraja_orta(terminal, form):
    host = form.get("host", "")
    # "Himoya": buyruqlarni ulaydigan belgilarni olib tashlaymiz
    host = host.replace(";", "").replace("&&", "")
    return terminal.shell("ping -c 1 " + host)


def daraja_qiyin(terminal, form):
    host = form.get("host", "")
    # "Himoya": xavfli belgilar qora ro'yxati, bo'sh joy ham taqiqlangan
    for belgi in [";", "&", "|", "`", "\n", "\r", "\t", " "]:
        if belgi in host:
            raise ValueError("Taqiqlangan belgi!")
    return terminal.shell("ping -c 1 " + host)


def daraja_xavfsiz(terminal, form):
    host = form.get("host", "")
    # To'g'ri yechim: 1) oq ro'yxat — faqat IP manzil yoki oddiy domen nomi;
    # 2) shell yo'q: argumentlar ro'yxat sifatida uzatiladi va tahlil qilinmaydi.
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not re.fullmatch(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*", host):
            raise ValueError("IP manzil yoki domen nomi noto'g'ri.")
    return terminal.ishga_tushir(["ping", "-c", "1", host])


HANDLERS = {
    "oson": daraja_oson,
    "orta": daraja_orta,
    "qiyin": daraja_qiyin,
    "xavfsiz": daraja_xavfsiz,
}

HINTS = {
    "oson": [
        "Manzil buyruq satriga to'g'ridan-to'g'ri qo'shiladi. Shell'da ikki buyruq qanday ajratiladi?",
        "127.0.0.1; whoami — ikkinchi buyruq ham bajariladimi?",
        "ls / bilan flag qayerdaligini toping, keyin cat bilan o'qing.",
    ],
    "orta": [
        "; va && o'chiriladi. Shell'da buyruqlarni ulashning boshqa yo'llari ham bor.",
        "Quvur belgisi | bir buyruq natijasini ikkinchisiga uzatadi — va ikkalasi ham bajariladi.",
        "127.0.0.1 | cat /flag.txt",
    ],
    "qiyin": [
        "Qora ro'yxatga qarang: buyruq natijasini joyiga qo'yadigan qaysi yozuv unutilgan?",
        "$(whoami) — ping xato xabarida manzil o'rnida nima chiqdi?",
        "Bo'sh joy taqiqlangan, lekin shell'da ${IFS} o'zgaruvchisi bo'sh joyga teng.",
        "$(cat${IFS}/flag.txt)",
    ],
    "xavfsiz": [
        "Bu darajada hujum ishlamaydi. Oldingi payload'larni sinab ko'ring.",
        "Qora ro'yxat emas, oq ro'yxat: faqat IP yoki domen ko'rinishidagi matn o'tadi.",
        "Argumentlar ro'yxat bilan uzatiladi — tekshiruv bo'lmaganda ham ; va $() oddiy matn bo'lib qolardi.",
    ],
}


@bp.route("/", methods=["GET", "POST"])
@core.login_required
def index():
    level = core.current_level()
    handler = HANDLERS[level]
    flag = core.make_flag(session["user_id"], MODULE, level) if level in core.SOLVABLE_LEVELS else "—"

    chiqish, error = None, None
    host = request.form.get("host", "")[:MAX_KIRISH]
    if request.method == "POST":
        try:
            chiqish = handler(Terminal(soxta_fs(flag)), {"host": host})
        except ValueError as exc:
            error = str(exc)

    return render_template(
        "cmdi.html",
        module=MODULE,
        host=host,
        max_kirish=MAX_KIRISH,
        chiqish=chiqish,
        error=error,
        hints=HINTS[level],
        source=inspect.getsource(handler),
        solved=core.solved_levels(session["user_id"], MODULE),
    )
