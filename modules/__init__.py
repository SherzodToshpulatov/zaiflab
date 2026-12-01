from . import auth, idor, sqli, xss

# Platformadagi barcha modullar. active=False — hali yozilmagan (keyingi bosqichlar).
MODULES = [
    {"slug": "sqli", "title": "SQL Injection", "scenario": "BozorUz do'konida qidiruv", "active": True},
    {"slug": "xss", "title": "XSS", "scenario": "Mahsulot sharhlari", "active": True},
    {"slug": "idor", "title": "IDOR", "scenario": "Boshqa mijozning buyurtmasi", "active": True},
    {"slug": "auth", "title": "Kuchsiz autentifikatsiya", "scenario": "TezPay kirish sahifasi", "active": True},
    {"slug": "csrf", "title": "CSRF", "scenario": "TezPay pul o'tkazmasi", "active": False},
    {"slug": "upload", "title": "Fayl yuklash", "scenario": "Profil rasmi", "active": False},
    {"slug": "cmdi", "title": "Command Injection", "scenario": "Admin 'ping' vositasi", "active": False},
    {"slug": "jwt", "title": "JWT zaifliklari", "scenario": "Universitet API", "active": False},
    {"slug": "ssrf", "title": "SSRF", "scenario": "URL orqali rasm yuklash", "active": False},
    {"slug": "path", "title": "Path Traversal", "scenario": "Hujjat yuklab olish", "active": False},
]


def register_modules(app):
    app.register_blueprint(sqli.bp)
    app.register_blueprint(xss.bp)
    app.register_blueprint(idor.bp)
    app.register_blueprint(auth.bp)
