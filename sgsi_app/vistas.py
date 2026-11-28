import csv
import io
from datetime import datetime, timedelta

from flask import (Blueprint, Response, abort, flash, g, redirect, render_template,
                   request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

from .db import ahora, get_db
from .logica import (TRATAMIENTOS, UMBRAL_PRIORIZADO, criticidad_activo, nivel_riesgo,
                     porcentaje, validar_clave, validar_control, validar_riesgo, zona_riesgo)
from .seguridad import (MAX_INTENTOS, MINUTOS_BLOQUEO, login_requerido, permiso,
                        registrar)

bp = Blueprint("main", __name__)

TIPOS_ACTIVO = ["Software", "Datos", "Hardware", "Red", "Documento", "Servicio", "Personas"]
DIMENSIONES = ["C", "I", "D", "C-I", "C-D", "I-D", "C-I-D"]
ESTADOS_IMPL = ["No iniciado", "En diseño", "Diseñado", "Implementado", "No aplica"]
ESTADOS_POL = ["Borrador", "En revisión", "Aprobada"]
ESTADOS_CHECK = ["Cumple", "Parcial", "No cumple", "No aplica"]

def _entero(nombre, defecto=0):
    try:
        return int(request.form.get(nombre, defecto))
    except (TypeError, ValueError):
        return defecto

def _texto(nombre):
    return (request.form.get(nombre) or "").strip()

@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        db = get_db()
        usuario = _texto("usuario")
        user = db.execute("SELECT * FROM usuarios WHERE usuario=?", (usuario,)).fetchone()
        error = "Usuario o contraseña incorrectos."
        if user and user["bloqueado_hasta"] and user["bloqueado_hasta"] > ahora():
            error = f"Cuenta bloqueada temporalmente por intentos fallidos. Intente en {MINUTOS_BLOQUEO} minutos."
            registrar("LOGIN_BLOQUEADO", "usuarios", usuario)
        elif user and user["activo"] and check_password_hash(user["hash"], request.form.get("clave", "")):
            db.execute("UPDATE usuarios SET intentos_fallidos=0, bloqueado_hasta=NULL WHERE id=?", (user["id"],))
            db.commit()
            session.clear()
            session.permanent = True
            session["uid"] = user["id"]
            g.user = user
            registrar("LOGIN_OK", "usuarios", usuario)
            destino = request.args.get("next", "")
            return redirect(destino if destino.startswith("/") and not destino.startswith("//")
                            else url_for("main.tablero"))
        else:
            if user:
                intentos = user["intentos_fallidos"] + 1
                bloqueo = None
                if intentos >= MAX_INTENTOS:
                    bloqueo = (datetime.now() + timedelta(minutes=MINUTOS_BLOQUEO)).strftime("%Y-%m-%d %H:%M:%S")
                    intentos = 0
                db.execute("UPDATE usuarios SET intentos_fallidos=?, bloqueado_hasta=? WHERE id=?",
                           (intentos, bloqueo, user["id"]))
                db.commit()
            registrar("LOGIN_FALLIDO", "usuarios", usuario)
        flash(error, "error")
    return render_template("login.html")

@bp.route("/logout", methods=["POST"])
def logout():
    if g.get("user"):
        registrar("LOGOUT", "usuarios", g.user["usuario"])
    session.clear()
    return redirect(url_for("main.login"))

@bp.route("/cuenta/clave", methods=["GET", "POST"])
@login_requerido
def cambiar_clave():
    if request.method == "POST":
        actual, nueva = request.form.get("actual", ""), request.form.get("nueva", "")
        errores = [] if check_password_hash(g.user["hash"], actual) else ["La contraseña actual no es correcta."]
        errores += validar_clave(nueva)
        if nueva != request.form.get("confirmar", ""):
            errores.append("La confirmación no coincide.")
        if not errores:
            db = get_db()
            db.execute("UPDATE usuarios SET hash=? WHERE id=?", (generate_password_hash(nueva), g.user["id"]))
            db.commit()
            registrar("CAMBIO_CLAVE", "usuarios", g.user["usuario"])
            flash("Contraseña actualizada.", "ok")
            return redirect(url_for("main.tablero"))
        for e in errores:
            flash(e, "error")
    return render_template("clave.html")

@bp.route("/")
@login_requerido
def tablero():
    db = get_db()
    activos = db.execute("SELECT * FROM activos").fetchall()
    riesgos = db.execute("SELECT * FROM riesgos").fetchall()
    controles = db.execute("SELECT * FROM controles").fetchall()
    politicas = db.execute("SELECT * FROM politicas").fetchall()
    checklist = db.execute("SELECT * FROM checklist").fetchall()

    con_propietario = sum(1 for a in activos if a["propietario"].strip())
    priorizados = [r for r in riesgos if nivel_riesgo(r["probabilidad"], r["impacto"]) >= UMBRAL_PRIORIZADO]
    tratados = [r for r in priorizados if r["tratamiento"] and r["tratamiento"] != "Aceptar"]
    evaluados = [c for c in controles if c["aplicable"] is not None]
    excluidos = [c for c in controles if c["aplicable"] == 0]
    excl_just = [c for c in excluidos if len((c["justificacion"] or "").strip()) >= 20]
    aprobadas = [p for p in politicas if p["estado"] == "Aprobada"]
    cumple = [c for c in checklist if c["estado"] == "Cumple"]
    parcial = [c for c in checklist if c["estado"] == "Parcial"]

    indicadores = [
        ("Activos con propietario y criticidad", porcentaje(con_propietario, len(activos)),
         f"{con_propietario} de {len(activos)} activos"),
        ("Riesgos priorizados con tratamiento", porcentaje(len(tratados), len(priorizados)),
         f"{len(tratados)} de {len(priorizados)} riesgos (nivel ≥ {UMBRAL_PRIORIZADO})"),
        ("Controles del Anexo A evaluados", porcentaje(len(evaluados), len(controles)),
         f"{len(evaluados)} de {len(controles)} controles"),
        ("Exclusiones justificadas en la SoA", porcentaje(len(excl_just), len(excluidos)),
         f"{len(excl_just)} de {len(excluidos)} exclusiones"),
        ("Políticas aprobadas", porcentaje(len(aprobadas), len(politicas)),
         f"{len(aprobadas)} de {len(politicas)} documentos"),
        ("Cumplimiento cláusulas 4 a 10", porcentaje(len(cumple) + 0.5 * len(parcial), len(checklist)),
         f"{len(cumple)} cumplen, {len(parcial)} parciales de {len(checklist)}"),
    ]

    mapa = {(p, i): [] for p in range(1, 6) for i in range(1, 6)}
    mapa_res = {(p, i): [] for p in range(1, 6) for i in range(1, 6)}
    for r in riesgos:
        mapa[(r["probabilidad"], r["impacto"])].append(r["codigo"])
        mapa_res[(r["prob_residual"], r["imp_residual"])].append(r["codigo"])

    zonas = {z: 0 for z in ("Extremo", "Alto", "Moderado", "Bajo")}
    for r in riesgos:
        zonas[zona_riesgo(nivel_riesgo(r["probabilidad"], r["impacto"]))] += 1

    dominios = db.execute(
        "SELECT dominio, COUNT(*) total, SUM(aplicable=1) aplicables, SUM(aplicable=0) excluidos "
        "FROM controles GROUP BY dominio ORDER BY MIN(orden)"
    ).fetchall()
    return render_template("tablero.html", indicadores=indicadores, mapa=mapa, mapa_res=mapa_res,
                           zonas=zonas, dominios=dominios, total_riesgos=len(riesgos))

@bp.route("/contexto", methods=["GET", "POST"])
@login_requerido
def contexto():
    db = get_db()
    if request.method == "POST":
        if not permiso_editar():
            abort(403)
        nombre, tipo, nec = _texto("nombre"), _texto("tipo"), _texto("necesidades")
        if nombre and tipo in ("Interna", "Externa") and nec:
            db.execute("INSERT INTO partes_interesadas (nombre, tipo, necesidades) VALUES (?,?,?)", (nombre, tipo, nec))
            db.commit()
            registrar("CREAR", "partes_interesadas", nombre)
            flash("Parte interesada registrada.", "ok")
        else:
            flash("Complete nombre, tipo y necesidades.", "error")
        return redirect(url_for("main.contexto"))
    partes = db.execute("SELECT * FROM partes_interesadas ORDER BY tipo, nombre").fetchall()
    requisitos = db.execute("SELECT * FROM requisitos_legales").fetchall()
    return render_template("contexto.html", partes=partes, requisitos=requisitos)

def permiso_editar():
    from .seguridad import puede
    return puede("editar")

@bp.route("/activos")
@login_requerido
def activos():
    db = get_db()
    q, tipo = request.args.get("q", "").strip(), request.args.get("tipo", "")
    sql = ("SELECT a.*, (SELECT COUNT(*) FROM riesgos r WHERE r.activo_id=a.id) n_riesgos "
           "FROM activos a WHERE 1=1")
    params = []
    if q:
        sql += " AND (a.nombre LIKE ? OR a.codigo LIKE ? OR a.propietario LIKE ?)"
        params += [f"%{q}%"] * 3
    if tipo:
        sql += " AND a.tipo=?"
        params.append(tipo)
    filas = db.execute(sql + " ORDER BY a.codigo", params).fetchall()
    return render_template("activos.html", activos=filas, tipos=TIPOS_ACTIVO, q=q, tipo=tipo)

@bp.route("/activos/nuevo", methods=["GET", "POST"])
@bp.route("/activos/<int:aid>/editar", methods=["GET", "POST"])
@permiso("editar")
def activo_form(aid=None):
    db = get_db()
    activo = db.execute("SELECT * FROM activos WHERE id=?", (aid,)).fetchone() if aid else None
    if aid and activo is None:
        abort(404)
    if request.method == "POST":
        datos = {k: _texto(k) for k in ("codigo", "nombre", "tipo", "descripcion", "propietario", "ubicacion", "formato")}
        cid = [_entero(k) for k in ("c", "i", "d")]
        errores = [f"El campo '{k}' es obligatorio." for k in ("codigo", "nombre", "tipo", "propietario") if not datos[k]]
        if datos["tipo"] and datos["tipo"] not in TIPOS_ACTIVO:
            errores.append("Tipo de activo no válido.")
        if any(not 1 <= v <= 5 for v in cid):
            errores.append("Las valoraciones C, I y D deben estar entre 1 y 5.")
        dup = db.execute("SELECT id FROM activos WHERE codigo=? AND id<>?", (datos["codigo"], aid or 0)).fetchone()
        if dup:
            errores.append("Ya existe un activo con ese código.")
        if not errores:
            valores = (datos["codigo"], datos["nombre"], datos["tipo"], datos["descripcion"], datos["propietario"],
                       datos["ubicacion"], datos["formato"], *cid, ahora())
            if aid:
                db.execute("UPDATE activos SET codigo=?, nombre=?, tipo=?, descripcion=?, propietario=?, ubicacion=?,"
                           " formato=?, c=?, i=?, d=?, actualizado=? WHERE id=?", (*valores, aid))
                registrar("EDITAR", "activos", f"{datos['codigo']} C{cid[0]} I{cid[1]} D{cid[2]}")
            else:
                db.execute("INSERT INTO activos (codigo, nombre, tipo, descripcion, propietario, ubicacion, formato,"
                           " c, i, d, actualizado) VALUES (?,?,?,?,?,?,?,?,?,?,?)", valores)
                registrar("CREAR", "activos", datos["codigo"])
            db.commit()
            flash(f"Activo {datos['codigo']} guardado. Criticidad: {criticidad_activo(*cid)}.", "ok")
            return redirect(url_for("main.activos"))
        for e in errores:
            flash(e, "error")
        activo = {**datos, "c": cid[0], "i": cid[1], "d": cid[2], "id": aid}
    return render_template("activo_form.html", activo=activo, tipos=TIPOS_ACTIVO)

@bp.route("/activos/<int:aid>/eliminar", methods=["POST"])
@permiso("editar")
def activo_eliminar(aid):
    db = get_db()
    activo = db.execute("SELECT * FROM activos WHERE id=?", (aid,)).fetchone() or abort(404)
    if db.execute("SELECT COUNT(*) FROM riesgos WHERE activo_id=?", (aid,)).fetchone()[0]:
        flash("No se puede eliminar un activo que tiene riesgos asociados (trazabilidad).", "error")
    else:
        db.execute("DELETE FROM activos WHERE id=?", (aid,))
        db.commit()
        registrar("ELIMINAR", "activos", activo["codigo"])
        flash(f"Activo {activo['codigo']} eliminado.", "ok")
    return redirect(url_for("main.activos"))

@bp.route("/riesgos")
@login_requerido
def riesgos():
    db = get_db()
    filas = db.execute(
        "SELECT r.*, a.codigo activo_codigo, a.nombre activo_nombre, "
        "(SELECT GROUP_CONCAT(control_codigo, ', ') FROM riesgo_control rc WHERE rc.riesgo_id=r.id) controles "
        "FROM riesgos r JOIN activos a ON a.id=r.activo_id ORDER BY r.probabilidad*r.impacto DESC, r.codigo"
    ).fetchall()
    zona = request.args.get("zona", "")
    if zona:
        filas = [r for r in filas if zona_riesgo(nivel_riesgo(r["probabilidad"], r["impacto"])) == zona]
    return render_template("riesgos.html", riesgos=filas, zona=zona)

@bp.route("/riesgos/nuevo", methods=["GET", "POST"])
@bp.route("/riesgos/<int:rid>/editar", methods=["GET", "POST"])
@permiso("editar")
def riesgo_form(rid=None):
    db = get_db()
    riesgo = db.execute("SELECT * FROM riesgos WHERE id=?", (rid,)).fetchone() if rid else None
    if rid and riesgo is None:
        abort(404)
    seleccion = [r["control_codigo"] for r in
                 db.execute("SELECT control_codigo FROM riesgo_control WHERE riesgo_id=?", (rid or 0,))]
    if request.method == "POST":
        datos = {k: _texto(k) for k in ("codigo", "amenaza", "vulnerabilidad", "dimension", "tratamiento",
                                        "plan", "responsable")}
        datos.update({k: _entero(k) for k in ("activo_id", "probabilidad", "impacto", "prob_residual", "imp_residual")})
        validos = {c["codigo"] for c in db.execute("SELECT codigo FROM controles WHERE aplicable=1")}
        datos["controles"] = [c for c in request.form.getlist("controles") if c in validos]
        errores = validar_riesgo(datos)
        if not db.execute("SELECT 1 FROM activos WHERE id=?", (datos["activo_id"],)).fetchone():
            errores.append("Debe seleccionar un activo válido.")
        if db.execute("SELECT 1 FROM riesgos WHERE codigo=? AND id<>?", (datos["codigo"], rid or 0)).fetchone():
            errores.append("Ya existe un riesgo con ese código.")
        if not errores:
            valores = (datos["codigo"], datos["activo_id"], datos["amenaza"], datos["vulnerabilidad"],
                       datos["dimension"], datos["probabilidad"], datos["impacto"], datos["tratamiento"],
                       datos["plan"], datos["responsable"], datos["prob_residual"], datos["imp_residual"], ahora())
            if rid:
                db.execute("UPDATE riesgos SET codigo=?, activo_id=?, amenaza=?, vulnerabilidad=?, dimension=?,"
                           " probabilidad=?, impacto=?, tratamiento=?, plan=?, responsable=?, prob_residual=?,"
                           " imp_residual=?, actualizado=? WHERE id=?", (*valores, rid))
                db.execute("DELETE FROM riesgo_control WHERE riesgo_id=?", (rid,))
                accion = "EDITAR"
            else:
                rid = db.execute("INSERT INTO riesgos (codigo, activo_id, amenaza, vulnerabilidad, dimension,"
                                 " probabilidad, impacto, tratamiento, plan, responsable, prob_residual,"
                                 " imp_residual, actualizado) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", valores).lastrowid
                accion = "CREAR"
            db.executemany("INSERT INTO riesgo_control VALUES (?,?)", [(rid, c) for c in datos["controles"]])
            db.commit()
            nivel = nivel_riesgo(datos["probabilidad"], datos["impacto"])
            registrar(accion, "riesgos", f"{datos['codigo']} nivel={nivel} trat={datos['tratamiento']}")
            flash(f"Riesgo {datos['codigo']} guardado. Nivel inherente {nivel} ({zona_riesgo(nivel)}).", "ok")
            return redirect(url_for("main.riesgos"))
        for e in errores:
            flash(e, "error")
        riesgo, seleccion = {**datos, "id": rid}, datos["controles"]
    activos_l = db.execute("SELECT id, codigo, nombre FROM activos ORDER BY codigo").fetchall()
    controles = db.execute("SELECT codigo, nombre, dominio FROM controles WHERE aplicable=1 ORDER BY orden").fetchall()
    return render_template("riesgo_form.html", riesgo=riesgo, activos=activos_l, controles=controles,
                           seleccion=seleccion, tratamientos=TRATAMIENTOS, dimensiones=DIMENSIONES)

@bp.route("/riesgos/<int:rid>/eliminar", methods=["POST"])
@permiso("editar")
def riesgo_eliminar(rid):
    db = get_db()
    r = db.execute("SELECT codigo FROM riesgos WHERE id=?", (rid,)).fetchone() or abort(404)
    db.execute("DELETE FROM riesgos WHERE id=?", (rid,))
    db.commit()
    registrar("ELIMINAR", "riesgos", r["codigo"])
    flash(f"Riesgo {r['codigo']} eliminado.", "ok")
    return redirect(url_for("main.riesgos"))

@bp.route("/soa")
@login_requerido
def soa():
    db = get_db()
    dominio, aplic = request.args.get("dominio", ""), request.args.get("aplicable", "")
    sql = ("SELECT c.*, (SELECT GROUP_CONCAT(r.codigo, ', ') FROM riesgo_control rc JOIN riesgos r "
           "ON r.id=rc.riesgo_id WHERE rc.control_codigo=c.codigo) riesgos FROM controles c WHERE 1=1")
    params = []
    if dominio:
        sql += " AND c.dominio=?"
        params.append(dominio)
    if aplic in ("0", "1"):
        sql += " AND c.aplicable=?"
        params.append(int(aplic))
    filas = db.execute(sql + " ORDER BY c.orden", params).fetchall()
    return render_template("soa.html", controles=filas, dominio=dominio, aplic=aplic,
                           dominios=["Organizacional", "Personas", "Físico", "Tecnológico"])

@bp.route("/soa/<codigo>", methods=["GET", "POST"])
@permiso("editar")
def control_form(codigo):
    db = get_db()
    control = db.execute("SELECT * FROM controles WHERE codigo=?", (codigo,)).fetchone() or abort(404)
    vinculados = db.execute(
        "SELECT r.codigo, r.amenaza FROM riesgo_control rc JOIN riesgos r ON r.id=rc.riesgo_id "
        "WHERE rc.control_codigo=?", (codigo,)).fetchall()
    if request.method == "POST":
        aplicable = {"1": 1, "0": 0}.get(request.form.get("aplicable"))
        just, estado, resp = _texto("justificacion"), _texto("estado_impl"), _texto("responsable")
        errores = validar_control(aplicable, just, len(vinculados))
        if estado not in ESTADOS_IMPL:
            errores.append("Estado de implementación no válido.")
        if aplicable == 0:
            estado = "No aplica"
        if not errores:
            db.execute("UPDATE controles SET aplicable=?, justificacion=?, estado_impl=?, responsable=? WHERE codigo=?",
                       (aplicable, just, estado, resp, codigo))
            db.commit()
            registrar("EDITAR", "controles", f"{codigo} aplicable={aplicable} estado={estado}")
            flash(f"Control {codigo} actualizado en la SoA.", "ok")
            return redirect(url_for("main.soa", dominio=control["dominio"]))
        for e in errores:
            flash(e, "error")
        control = {**dict(control), "aplicable": aplicable, "justificacion": just,
                   "estado_impl": estado, "responsable": resp}
    return render_template("control_form.html", control=control, vinculados=vinculados, estados=ESTADOS_IMPL)

@bp.route("/politicas")
@login_requerido
def politicas():
    filas = get_db().execute("SELECT * FROM politicas ORDER BY codigo").fetchall()
    return render_template("politicas.html", politicas=filas)

@bp.route("/politicas/nueva", methods=["GET", "POST"])
@bp.route("/politicas/<int:pid>/editar", methods=["GET", "POST"])
@permiso("editar")
def politica_form(pid=None):
    db = get_db()
    pol = db.execute("SELECT * FROM politicas WHERE id=?", (pid,)).fetchone() if pid else None
    if pid and pol is None:
        abort(404)
    if request.method == "POST":
        d = {k: _texto(k) for k in ("codigo", "nombre", "objetivo", "version", "propietario", "estado",
                                    "fecha_aprobacion", "controles")}
        errores = [f"El campo '{k}' es obligatorio." for k in ("codigo", "nombre", "version", "propietario") if not d[k]]
        if d["estado"] not in ESTADOS_POL:
            errores.append("Estado no válido.")
        if d["estado"] == "Aprobada" and not d["fecha_aprobacion"]:
            errores.append("Una política aprobada requiere fecha de aprobación (control documental 7.5.3).")
        if d["estado"] != "Aprobada":
            d["fecha_aprobacion"] = ""
        if db.execute("SELECT 1 FROM politicas WHERE codigo=? AND id<>?", (d["codigo"], pid or 0)).fetchone():
            errores.append("Ya existe una política con ese código.")
        if not errores:
            vals = tuple(d[k] for k in ("codigo", "nombre", "objetivo", "version", "propietario", "estado",
                                        "fecha_aprobacion", "controles"))
            if pid:
                db.execute("UPDATE politicas SET codigo=?, nombre=?, objetivo=?, version=?, propietario=?, estado=?,"
                           " fecha_aprobacion=?, controles=? WHERE id=?", (*vals, pid))
            else:
                db.execute("INSERT INTO politicas (codigo, nombre, objetivo, version, propietario, estado,"
                           " fecha_aprobacion, controles) VALUES (?,?,?,?,?,?,?,?)", vals)
            db.commit()
            registrar("EDITAR" if pid else "CREAR", "politicas", f"{d['codigo']} v{d['version']} {d['estado']}")
            flash(f"Política {d['codigo']} guardada.", "ok")
            return redirect(url_for("main.politicas"))
        for e in errores:
            flash(e, "error")
        pol = {**d, "id": pid}
    return render_template("politica_form.html", pol=pol, estados=ESTADOS_POL)

@bp.route("/validacion", methods=["GET", "POST"])
@login_requerido
def validacion():
    db = get_db()
    if request.method == "POST":
        if not permiso_editar():
            abort(403)
        item = _entero("id")
        estado, evid = _texto("estado"), _texto("evidencia")
        if estado in ESTADOS_CHECK and db.execute("SELECT 1 FROM checklist WHERE id=?", (item,)).fetchone():
            db.execute("UPDATE checklist SET estado=?, evidencia=? WHERE id=?", (estado, evid, item))
            db.commit()
            registrar("EDITAR", "checklist", f"id={item} estado={estado}")
            flash("Requisito actualizado.", "ok")
        return redirect(url_for("main.validacion"))
    filas = db.execute("SELECT * FROM checklist ORDER BY id").fetchall()
    return render_template("validacion.html", items=filas, estados=ESTADOS_CHECK)

@bp.route("/bitacora")
@permiso("bitacora")
def bitacora():
    filas = get_db().execute("SELECT * FROM bitacora ORDER BY id DESC LIMIT 300").fetchall()
    return render_template("bitacora.html", eventos=filas)

@bp.route("/usuarios", methods=["GET", "POST"])
@permiso("usuarios")
def usuarios():
    db = get_db()
    if request.method == "POST":
        accion = request.form.get("accion")
        if accion == "crear":
            u, n, rol, clave = _texto("usuario"), _texto("nombre"), _texto("rol"), request.form.get("clave", "")
            errores = validar_clave(clave)
            if not u or not n or rol not in ("admin", "oficial", "auditor"):
                errores.append("Complete usuario, nombre y rol.")
            if db.execute("SELECT 1 FROM usuarios WHERE usuario=?", (u,)).fetchone():
                errores.append("El usuario ya existe.")
            if errores:
                for e in errores:
                    flash(e, "error")
            else:
                db.execute("INSERT INTO usuarios (usuario, nombre, rol, hash, creado) VALUES (?,?,?,?,?)",
                           (u, n, rol, generate_password_hash(clave), ahora()))
                db.commit()
                registrar("CREAR", "usuarios", f"{u} rol={rol}")
                flash(f"Usuario {u} creado.", "ok")
        elif accion == "estado":
            uid = _entero("id")
            if uid == g.user["id"]:
                flash("No puede desactivar su propia cuenta.", "error")
            else:
                db.execute("UPDATE usuarios SET activo = 1 - activo WHERE id=?", (uid,))
                db.commit()
                registrar("CAMBIO_ESTADO", "usuarios", f"id={uid}")
                flash("Estado del usuario actualizado.", "ok")
        return redirect(url_for("main.usuarios"))
    filas = db.execute("SELECT id, usuario, nombre, rol, activo, creado FROM usuarios ORDER BY id").fetchall()
    return render_template("usuarios.html", usuarios=filas)

@bp.route("/exportar/<tipo>.csv")
@login_requerido
def exportar(tipo):
    db = get_db()
    salida = io.StringIO()
    w = csv.writer(salida, delimiter=";")
    if tipo == "soa":
        w.writerow(["Control", "Dominio", "Nombre", "Aplicable", "Justificación", "Estado", "Responsable"])
        for c in db.execute("SELECT * FROM controles ORDER BY orden"):
            w.writerow([c["codigo"], c["dominio"], c["nombre"],
                        {1: "Sí", 0: "No"}.get(c["aplicable"], "Sin evaluar"),
                        c["justificacion"], c["estado_impl"], c["responsable"] or ""])
    elif tipo == "riesgos":
        w.writerow(["Riesgo", "Activo", "Amenaza", "Vulnerabilidad", "CID", "P", "I", "Nivel", "Zona",
                    "Tratamiento", "P res", "I res", "Nivel residual", "Controles"])
        for r in db.execute("SELECT r.*, a.codigo ac, (SELECT GROUP_CONCAT(control_codigo, ' ') FROM riesgo_control "
                            "WHERE riesgo_id=r.id) ctrls FROM riesgos r JOIN activos a ON a.id=r.activo_id "
                            "ORDER BY r.codigo"):
            n, nr = nivel_riesgo(r["probabilidad"], r["impacto"]), nivel_riesgo(r["prob_residual"], r["imp_residual"])
            w.writerow([r["codigo"], r["ac"], r["amenaza"], r["vulnerabilidad"], r["dimension"], r["probabilidad"],
                        r["impacto"], n, zona_riesgo(n), r["tratamiento"], r["prob_residual"], r["imp_residual"],
                        nr, r["ctrls"] or ""])
    elif tipo == "activos":
        w.writerow(["Código", "Nombre", "Tipo", "Propietario", "Ubicación", "C", "I", "D", "Criticidad"])
        for a in db.execute("SELECT * FROM activos ORDER BY codigo"):
            w.writerow([a["codigo"], a["nombre"], a["tipo"], a["propietario"], a["ubicacion"], a["c"], a["i"],
                        a["d"], criticidad_activo(a["c"], a["i"], a["d"])])
    else:
        abort(404)
    registrar("EXPORTAR", tipo, "CSV")
    return Response("﻿" + salida.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename=sgsi_{tipo}.csv"})

@bp.app_errorhandler(403)
def prohibido(_e):
    return render_template("error.html", codigo=403, mensaje="No tiene permisos para esta acción."), 403

@bp.app_errorhandler(404)
def no_encontrado(_e):
    return render_template("error.html", codigo=404, mensaje="El recurso solicitado no existe."), 404

@bp.app_errorhandler(400)
def solicitud_invalida(_e):
    return render_template("error.html", codigo=400, mensaje="Solicitud no válida o sesión expirada."), 400
