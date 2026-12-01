from . import auth, cmdi, csrf, idor, jwt, path, sqli, ssrf, upload, xss

# Platformadagi barcha modullar. active=False — o'chirilgan yoki hali yozilmagan.
MODULES = [
    {"slug": "sqli", "title": "SQL Injection", "scenario": "BozorUz do'konida qidiruv", "active": True},
    {"slug": "xss", "title": "XSS", "scenario": "Mahsulot sharhlari", "active": True},
    {"slug": "idor", "title": "IDOR", "scenario": "Boshqa mijozning buyurtmasi", "active": True},
    {"slug": "auth", "title": "Kuchsiz autentifikatsiya", "scenario": "TezPay kirish sahifasi", "active": True},
    {"slug": "csrf", "title": "CSRF", "scenario": "TezPay pul o'tkazmasi", "active": True},
    {"slug": "upload", "title": "Fayl yuklash", "scenario": "Profil rasmi", "active": True},
    {"slug": "cmdi", "title": "Command Injection", "scenario": "Admin 'ping' vositasi", "active": True},
    {"slug": "jwt", "title": "JWT zaifliklari", "scenario": "Universitet API", "active": True},
    {"slug": "ssrf", "title": "SSRF", "scenario": "URL orqali rasm yuklash", "active": True},
    {"slug": "path", "title": "Path Traversal", "scenario": "Hujjat yuklab olish", "active": True},
]


def register_modules(app):
    app.register_blueprint(sqli.bp)
    app.register_blueprint(xss.bp)
    app.register_blueprint(idor.bp)
    app.register_blueprint(auth.bp)
    app.register_blueprint(csrf.bp)
    app.register_blueprint(upload.bp)
    app.register_blueprint(cmdi.bp)
    app.register_blueprint(jwt.bp)
    app.register_blueprint(ssrf.bp)
    app.register_blueprint(path.bp)
