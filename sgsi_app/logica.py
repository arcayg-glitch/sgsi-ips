
UMBRAL_ACEPTACION = 4
UMBRAL_PRIORIZADO = 10
TRATAMIENTOS = ("Mitigar", "Transferir", "Evitar", "Aceptar")

def nivel_riesgo(probabilidad: int, impacto: int) -> int:
    for v in (probabilidad, impacto):
        if not isinstance(v, int) or not 1 <= v <= 5:
            raise ValueError("Probabilidad e impacto deben ser enteros entre 1 y 5")
    return probabilidad * impacto

def zona_riesgo(nivel: int) -> str:
    if nivel <= UMBRAL_ACEPTACION:
        return "Bajo"
    if nivel < UMBRAL_PRIORIZADO:
        return "Moderado"
    if nivel < 15:
        return "Alto"
    return "Extremo"

def criticidad_activo(c: int, i: int, d: int) -> str:
    valor = max(c, i, d)
    return {5: "Crítica", 4: "Alta", 3: "Media"}.get(valor, "Baja")

def validar_riesgo(datos: dict) -> list:
    errores = []
    for campo in ("codigo", "amenaza", "vulnerabilidad", "dimension", "tratamiento"):
        if not str(datos.get(campo, "")).strip():
            errores.append(f"El campo '{campo}' es obligatorio.")
    try:
        inherente = nivel_riesgo(datos["probabilidad"], datos["impacto"])
        residual = nivel_riesgo(datos["prob_residual"], datos["imp_residual"])
    except (KeyError, ValueError) as exc:
        errores.append(str(exc))
        return errores
    trat = datos.get("tratamiento")
    if trat and trat not in TRATAMIENTOS:
        errores.append("Tratamiento no válido.")
    if residual > inherente:
        errores.append("El riesgo residual no puede ser mayor que el riesgo inherente.")
    if trat == "Aceptar" and inherente >= 15:
        errores.append("Un riesgo en zona Extrema no puede aceptarse; debe tratarse.")
    if trat == "Mitigar" and not datos.get("controles"):
        errores.append("Para mitigar un riesgo debe asociar al menos un control del Anexo A.")
    if trat == "Aceptar" and residual > UMBRAL_PRIORIZADO:
        errores.append("Solo se aceptan riesgos con nivel residual menor al umbral de priorización (10).")
    return errores

def validar_control(aplicable, justificacion: str, riesgos_vinculados: int) -> list:
    errores = []
    if aplicable not in (0, 1):
        errores.append("Debe indicar si el control es aplicable o excluido.")
    if len((justificacion or "").strip()) < 20:
        errores.append("La justificación debe tener al menos 20 caracteres (requisito 6.1.3 d).")
    if aplicable == 0 and riesgos_vinculados > 0:
        errores.append(
            f"No se puede excluir: el control está asociado a {riesgos_vinculados} riesgo(s) en tratamiento."
        )
    return errores

def validar_clave(clave: str) -> list:
    errores = []
    if len(clave) < 10:
        errores.append("La contraseña debe tener mínimo 10 caracteres.")
    if not any(ch.isupper() for ch in clave):
        errores.append("Debe incluir al menos una mayúscula.")
    if not any(ch.isdigit() for ch in clave):
        errores.append("Debe incluir al menos un número.")
    if all(ch.isalnum() for ch in clave):
        errores.append("Debe incluir al menos un carácter especial.")
    return errores

def porcentaje(parte: int, total: int) -> float:
    return round(100.0 * parte / total, 1) if total else 0.0
