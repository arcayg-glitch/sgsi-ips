import pytest

from sgsi_app.logica import (criticidad_activo, nivel_riesgo, validar_clave, validar_control,
                             validar_riesgo, zona_riesgo)

def riesgo(**kw):
    base = dict(codigo="R-X", amenaza="a", vulnerabilidad="v", dimension="C", tratamiento="Mitigar",
                probabilidad=4, impacto=5, prob_residual=2, imp_residual=3, controles=["5.15"])
    base.update(kw)
    return base

def test_nivel_es_probabilidad_por_impacto():
    assert nivel_riesgo(4, 5) == 20
    assert nivel_riesgo(1, 1) == 1

@pytest.mark.parametrize("p,i", [(0, 3), (6, 1), (3, "x")])
def test_nivel_rechaza_valores_fuera_de_escala(p, i):
    with pytest.raises(ValueError):
        nivel_riesgo(p, i)

@pytest.mark.parametrize("nivel,zona", [(1, "Bajo"), (4, "Bajo"), (5, "Moderado"), (9, "Moderado"),
                                        (10, "Alto"), (14, "Alto"), (15, "Extremo"), (25, "Extremo")])
def test_limites_de_zona(nivel, zona):
    assert zona_riesgo(nivel) == zona

def test_criticidad_toma_el_maximo_cid():
    assert criticidad_activo(2, 5, 1) == "Crítica"
    assert criticidad_activo(3, 2, 1) == "Media"
    assert criticidad_activo(1, 2, 2) == "Baja"

def test_riesgo_valido_sin_errores():
    assert validar_riesgo(riesgo()) == []

def test_residual_mayor_que_inherente_es_error():
    assert any("residual" in e for e in validar_riesgo(riesgo(probabilidad=2, impacto=2, prob_residual=3, imp_residual=3)))

def test_riesgo_extremo_no_se_puede_aceptar():
    assert any("Extrema" in e for e in validar_riesgo(riesgo(tratamiento="Aceptar", controles=[])))

def test_mitigar_exige_controles():
    assert any("control" in e for e in validar_riesgo(riesgo(controles=[])))

def test_exclusion_de_control_vinculado_a_riesgo_es_error():
    assert validar_control(0, "Justificación suficientemente larga", riesgos_vinculados=2)

def test_control_requiere_justificacion():
    assert validar_control(1, "corta", 0)
    assert validar_control(1, "Aplica por requisito legal de la Ley 1581", 0) == []

def test_politica_de_contrasenas():
    assert validar_clave("debil")
    assert validar_clave("Segura#2026") == []
