import sqlite3
from datetime import datetime

from flask import current_app, g
from werkzeug.security import generate_password_hash

from . import seed_data

SCHEMA = """
CREATE TABLE IF NOT EXISTS usuarios (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    usuario TEXT UNIQUE NOT NULL,
    nombre TEXT NOT NULL,
    rol TEXT NOT NULL CHECK (rol IN ('admin','oficial','auditor')),
    hash TEXT NOT NULL,
    intentos_fallidos INTEGER NOT NULL DEFAULT 0,
    bloqueado_hasta TEXT,
    activo INTEGER NOT NULL DEFAULT 1,
    creado TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS partes_interesadas (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    nombre TEXT NOT NULL, tipo TEXT NOT NULL, necesidades TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS requisitos_legales (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    norma TEXT NOT NULL, descripcion TEXT NOT NULL, aplicacion TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS activos (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    codigo TEXT UNIQUE NOT NULL,
    nombre TEXT NOT NULL,
    tipo TEXT NOT NULL,
    descripcion TEXT,
    propietario TEXT NOT NULL,
    ubicacion TEXT,
    formato TEXT,
    c INTEGER NOT NULL CHECK (c BETWEEN 1 AND 5),
    i INTEGER NOT NULL CHECK (i BETWEEN 1 AND 5),
    d INTEGER NOT NULL CHECK (d BETWEEN 1 AND 5),
    actualizado TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS controles (
    codigo TEXT PRIMARY KEY,
    orden INTEGER NOT NULL,
    dominio TEXT NOT NULL,
    nombre TEXT NOT NULL,
    aplicable INTEGER,
    justificacion TEXT,
    estado_impl TEXT NOT NULL DEFAULT 'No iniciado',
    responsable TEXT
);
CREATE TABLE IF NOT EXISTS riesgos (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    codigo TEXT UNIQUE NOT NULL,
    activo_id INTEGER NOT NULL REFERENCES activos(id),
    amenaza TEXT NOT NULL,
    vulnerabilidad TEXT NOT NULL,
    dimension TEXT NOT NULL,
    probabilidad INTEGER NOT NULL CHECK (probabilidad BETWEEN 1 AND 5),
    impacto INTEGER NOT NULL CHECK (impacto BETWEEN 1 AND 5),
    tratamiento TEXT NOT NULL,
    plan TEXT,
    responsable TEXT,
    prob_residual INTEGER NOT NULL CHECK (prob_residual BETWEEN 1 AND 5),
    imp_residual INTEGER NOT NULL CHECK (imp_residual BETWEEN 1 AND 5),
    actualizado TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS riesgo_control (
    riesgo_id INTEGER NOT NULL REFERENCES riesgos(id) ON DELETE CASCADE,
    control_codigo TEXT NOT NULL REFERENCES controles(codigo),
    PRIMARY KEY (riesgo_id, control_codigo)
);
CREATE TABLE IF NOT EXISTS politicas (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    codigo TEXT UNIQUE NOT NULL,
    nombre TEXT NOT NULL,
    objetivo TEXT,
    version TEXT NOT NULL,
    propietario TEXT NOT NULL,
    estado TEXT NOT NULL,
    fecha_aprobacion TEXT,
    controles TEXT
);
CREATE TABLE IF NOT EXISTS checklist (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    clausula TEXT NOT NULL,
    requisito TEXT NOT NULL,
    estado TEXT NOT NULL,
    evidencia TEXT
);
CREATE TABLE IF NOT EXISTS bitacora (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    fecha TEXT NOT NULL,
    usuario TEXT,
    accion TEXT NOT NULL,
    entidad TEXT NOT NULL,
    detalle TEXT,
    ip TEXT
);
"""

def ahora():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db

def close_db(_exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()

def init_db(seed=True):
    db = get_db()
    db.executescript(SCHEMA)
    if seed and db.execute("SELECT COUNT(*) FROM controles").fetchone()[0] == 0:
        _seed(db)
    db.commit()

def _seed(db):
    for usuario, nombre, rol, clave in seed_data.USUARIOS:
        db.execute(
            "INSERT INTO usuarios (usuario, nombre, rol, hash, creado) VALUES (?,?,?,?,?)",
            (usuario, nombre, rol, generate_password_hash(clave), ahora()),
        )
    db.executemany(
        "INSERT INTO partes_interesadas (nombre, tipo, necesidades) VALUES (?,?,?)",
        seed_data.PARTES_INTERESADAS,
    )
    db.executemany(
        "INSERT INTO requisitos_legales (norma, descripcion, aplicacion) VALUES (?,?,?)",
        seed_data.REQUISITOS_LEGALES,
    )
    orden = 0
    for dominio, lista in seed_data.CONTROLES.items():
        for codigo, nombre in lista:
            orden += 1
            if codigo in seed_data.EXCLUSIONES:
                aplicable, just, estado = 0, seed_data.EXCLUSIONES[codigo], "No aplica"
            else:
                aplicable = 1
                just = "Aplicable por requisito de tratamiento de riesgos y marco legal de información clínica."
                estado = "Diseñado" if orden % 3 else "En diseño"
            db.execute(
                "INSERT INTO controles (codigo, orden, dominio, nombre, aplicable, justificacion, estado_impl)"
                " VALUES (?,?,?,?,?,?,?)",
                (codigo, orden, dominio, nombre, aplicable, just, estado),
            )
    for a in seed_data.ACTIVOS:
        db.execute(
            "INSERT INTO activos (codigo, nombre, tipo, descripcion, propietario, ubicacion, formato, c, i, d, actualizado)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (*a, ahora()),
        )
    for (cod, act, amen, vul, dim, p, i, trat, plan, resp, pr, ir, ctrls) in seed_data.RIESGOS:
        activo_id = db.execute("SELECT id FROM activos WHERE codigo=?", (act,)).fetchone()[0]
        cur = db.execute(
            "INSERT INTO riesgos (codigo, activo_id, amenaza, vulnerabilidad, dimension, probabilidad, impacto,"
            " tratamiento, plan, responsable, prob_residual, imp_residual, actualizado)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (cod, activo_id, amen, vul, dim, p, i, trat, plan, resp, pr, ir, ahora()),
        )
        for c in ctrls:
            db.execute("INSERT INTO riesgo_control VALUES (?,?)", (cur.lastrowid, c))
    db.executemany(
        "INSERT INTO politicas (codigo, nombre, objetivo, version, propietario, estado, fecha_aprobacion, controles)"
        " VALUES (?,?,?,?,?,?,?,?)",
        seed_data.POLITICAS,
    )
    db.executemany(
        "INSERT INTO checklist (clausula, requisito, estado, evidencia) VALUES (?,?,?,?)",
        seed_data.CHECKLIST,
    )
