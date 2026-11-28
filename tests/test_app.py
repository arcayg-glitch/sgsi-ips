from .conftest import ingresar, token

def test_requiere_autenticacion(client):
    r = client.get("/")
    assert r.status_code == 302 and "/login" in r.headers["Location"]

def test_login_correcto_y_fallido(client):
    assert ingresar(client, "oficial", "mala").status_code == 200
    r = ingresar(client)
    assert r.status_code == 302
    assert "Tablero del SGSI" in client.get("/").get_data(as_text=True)

def test_bloqueo_tras_cinco_intentos(client):
    for _ in range(5):
        ingresar(client, "oficial", "incorrecta")
    html = ingresar(client).get_data(as_text=True)
    assert "bloqueada" in html

def test_post_sin_csrf_es_rechazado(oficial):
    r = oficial.post("/activos/nuevo", data={"codigo": "ACT-99"})
    assert r.status_code == 400

def test_cabeceras_de_seguridad(client):
    r = client.get("/login")
    assert r.headers["X-Frame-Options"] == "DENY"
    assert "default-src 'self'" in r.headers["Content-Security-Policy"]

def test_soa_tiene_93_controles(oficial, app):
    from sgsi_app.db import get_db
    with app.app_context():
        assert get_db().execute("SELECT COUNT(*) FROM controles").fetchone()[0] == 93
    assert oficial.get("/soa").get_data(as_text=True).count("/soa/") >= 93

def test_crear_activo_y_bitacora(oficial):
    t = token(oficial, "/activos/nuevo")
    r = oficial.post("/activos/nuevo", data={"csrf_token": t, "codigo": "ACT-99", "nombre": "Telemedicina",
                                             "tipo": "Software", "propietario": "Jefe de TI", "c": 5, "i": 4, "d": 3})
    assert r.status_code == 302
    assert "ACT-99" in oficial.get("/activos").get_data(as_text=True)
    assert "ACT-99" in oficial.get("/bitacora").get_data(as_text=True)

def test_riesgo_mitigar_sin_controles_es_rechazado(oficial):
    t = token(oficial, "/riesgos/nuevo")
    r = oficial.post("/riesgos/nuevo", data={"csrf_token": t, "codigo": "R-99", "activo_id": 1, "amenaza": "x",
                                             "vulnerabilidad": "y", "dimension": "C", "tratamiento": "Mitigar",
                                             "probabilidad": 4, "impacto": 4, "prob_residual": 2, "imp_residual": 2})
    assert r.status_code == 200
    assert "al menos un control" in r.get_data(as_text=True)

def test_no_se_excluye_control_vinculado(oficial):
    t = token(oficial, "/soa/8.13")
    r = oficial.post("/soa/8.13", data={"csrf_token": t, "aplicable": "0", "estado_impl": "No aplica",
                                        "justificacion": "Intento de exclusión de un control en uso"})
    assert "No se puede excluir" in r.get_data(as_text=True)

def test_auditor_solo_lectura(auditor):
    assert auditor.get("/riesgos").status_code == 200
    assert auditor.get("/riesgos/nuevo").status_code == 403
    assert auditor.get("/usuarios").status_code == 403

def test_exportar_soa_csv(oficial):
    r = oficial.get("/exportar/soa.csv")
    assert r.mimetype == "text/csv"
    assert r.get_data(as_text=True).count("\n") == 94
