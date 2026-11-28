import secrets
from functools import wraps

from flask import abort, flash, g, redirect, request, session, url_for

from .db import ahora, get_db

MAX_INTENTOS = 5
MINUTOS_BLOQUEO = 15

PERMISOS = {
    "admin": {"leer", "editar", "usuarios", "bitacora"},
    "oficial": {"leer", "editar", "bitacora"},
    "auditor": {"leer", "bitacora"},
}

def registrar(accion, entidad, detalle=""):
    db = get_db()
    usuario = g.user["usuario"] if g.get("user") else None
    db.execute(
        "INSERT INTO bitacora (fecha, usuario, accion, entidad, detalle, ip) VALUES (?,?,?,?,?,?)",
        (ahora(), usuario, accion, entidad, detalle[:500], request.remote_addr),
    )
    db.commit()

def cargar_usuario():
    uid = session.get("uid")
    g.user = None
    if uid is not None:
        g.user = get_db().execute(
            "SELECT * FROM usuarios WHERE id=? AND activo=1", (uid,)
        ).fetchone()
        if g.user is None:
            session.clear()

def login_requerido(vista):
    @wraps(vista)
    def envoltura(*args, **kwargs):
        if g.get("user") is None:
            return redirect(url_for("main.login", next=request.path))
        return vista(*args, **kwargs)
    return envoltura

def permiso(nombre):
    def decorador(vista):
        @wraps(vista)
        def envoltura(*args, **kwargs):
            if g.get("user") is None:
                return redirect(url_for("main.login"))
            if nombre not in PERMISOS.get(g.user["rol"], set()):
                registrar("ACCESO_DENEGADO", request.path, f"permiso requerido: {nombre}")
                abort(403)
            return vista(*args, **kwargs)
        return envoltura
    return decorador

def puede(nombre):
    return bool(g.get("user")) and nombre in PERMISOS.get(g.user["rol"], set())

def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]

def verificar_csrf():
    if request.method == "POST":
        enviado = request.form.get("csrf_token", "")
        if not enviado or not secrets.compare_digest(enviado, session.get("csrf", "")):
            flash("La sesión expiró o el formulario no es válido. Intente de nuevo.", "error")
            abort(400)

def cabeceras_seguridad(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; frame-ancestors 'none'"
    )
    resp.headers["Cache-Control"] = "no-store"
    return resp
