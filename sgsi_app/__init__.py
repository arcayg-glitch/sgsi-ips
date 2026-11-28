import os
import secrets
from datetime import timedelta

from flask import Flask

from . import db, seguridad
from .logica import criticidad_activo, nivel_riesgo, zona_riesgo

def create_app(config=None):
    app = Flask(__name__, instance_relative_config=True)
    app.config.update(
        SECRET_KEY=os.environ.get("SGSI_SECRET_KEY") or secrets.token_hex(32),
        DATABASE=os.environ.get("SGSI_DB") or os.path.join(app.instance_path, "sgsi.sqlite"),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("SGSI_HTTPS") == "1",
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
    )
    if config:
        app.config.update(config)
    os.makedirs(app.instance_path, exist_ok=True)

    app.teardown_appcontext(db.close_db)
    app.before_request(seguridad.cargar_usuario)
    app.before_request(seguridad.verificar_csrf)
    app.after_request(seguridad.cabeceras_seguridad)

    app.jinja_env.globals.update(
        csrf_token=seguridad.csrf_token,
        puede=seguridad.puede,
        nivel_riesgo=nivel_riesgo,
        zona_riesgo=zona_riesgo,
        criticidad_activo=criticidad_activo,
    )

    from .vistas import bp
    app.register_blueprint(bp)

    with app.app_context():
        db.init_db(seed=app.config.get("SEED", True))

    @app.cli.command("reset-db")
    def reset_db():
        path = app.config["DATABASE"]
        if os.path.exists(path):
            os.remove(path)
        db.init_db()
        print("Base de datos recreada:", path)

    return app
