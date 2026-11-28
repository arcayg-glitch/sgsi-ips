# SGSI-IPS (Prototipo TRL 5)

Aplicación web desarrollada como apoyo para el diseño de un **Sistema de Gestión de Seguridad de la Información (SGSI)** bajo la norma **ISO/IEC 27001:2022**, enfocada en la protección de datos clínicos dentro de una IPS privada en Colombia.

Proyecto de grado — Ingeniería de Sistemas, UNAD (curso 202016907)  
Autor: Gustavo Adolfo Arcay Crespo

> **Nota sobre los datos:** Los activos, escenarios de riesgo, políticas y usuarios precargados en esta herramienta son completamente ficticios. No se incluye información real de pacientes ni de instituciones prestadoras de salud.

## Alcance funcional

La aplicación cubre los componentes principales exigidos por la norma para la fase de diseño y planificación del SGSI:

- **Contexto y alcance (Cláusula 4 y control 5.31):** registro de partes interesadas internas y externas junto con el marco normativo aplicable al sector salud en Colombia (Ley 1581 de 2012, Resolución 1995 de 1999, Ley 2015 de 2020, entre otras).
- **Inventario de activos (Controles 5.9 y 5.12):** catálogo de activos de información clínica con valoración de Confidencialidad, Integridad y Disponibilidad (escala 1 a 5) y cálculo automático de criticidad.
- **Matriz de riesgos (Cláusulas 6.1.2, 6.1.3, 8.2 y 8.3):** evaluación de riesgo inherente y residual ($P \times I$), mapas de calor $5 \times 5$ y planes de tratamiento vinculados a controles.
- **Declaración de Aplicabilidad - SoA (Cláusula 6.1.3 d):** gestión de los 93 controles del Anexo A de ISO/IEC 27001:2022 organizados por dominio, con justificación obligatoria de inclusión o exclusión.
- **Políticas y procedimientos (Cláusula 7.5):** control documental con versionamiento, estados de revisión/aprobación y trazabilidad hacia controles del Anexo A.
- **Lista de chequeo de conformidad (Cláusula 9):** instrumento de verificación sobre los requisitos de las cláusulas 4 a 10 para validar el diseño del sistema.
- **Tablero de indicadores (Cláusula 9.1):** resumen visual del avance en valoración de activos, tratamiento de riesgos priorizados, estado de la SoA y cumplimiento general.
- **Auditoría y control de acceso (Controles 8.15 y 5.15 – 5.18):** administración de usuarios por rol y bitácora de eventos del sistema.

### Reglas de negocio incorporadas

El sistema valida automáticamente varias restricciones propias de la metodología:
- El nivel de riesgo se calcula como $Probabilidad \times Impacto$, clasificando los resultados en **Bajo** (1–4), **Moderado** (5–9), **Alto** (10–14) y **Extremo** (15–25).
- Ningún riesgo en zona **Extrema** puede marcarse como *Aceptado*; requiere tratamiento obligatorio.
- La opción *Mitigar* exige asociar al menos un control aplicable del Anexo A.
- El nivel de riesgo residual no puede superar al riesgo inherente inicial.
- No es posible excluir en la SoA un control que esté vinculado al tratamiento de algún riesgo activo, y cualquier decisión de aplicabilidad exige una justificación mínima de 20 caracteres.

### Medidas de seguridad de la aplicación

Para el desarrollo se aplicaron prácticas de codificación segura: almacenamiento de contraseñas mediante hash (`werkzeug.security`), bloqueo temporal tras 5 intentos fallidos de ingreso, expiración de sesión por inactividad a los 30 minutos, tokens anti-CSRF en formularios, control de acceso basado en roles (RBAC), cabeceras HTTP restrictivas (`Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`), consultas SQL parametrizadas y registro en bitácora de las operaciones de escritura y acceso.

## Requisitos previos

- Python 3.10 o superior
- Git

## Puesta en marcha

1. Clonar el repositorio e ingresar a la carpeta del proyecto:
   ```bash
   git clone https://github.com/<usuario>/sgsi-ips.git
   cd sgsi-ips
   ```

2. Crear y activar un entorno virtual:
   ```bash
   python -m venv .venv
   # En Windows:
   .venv\Scripts\activate
   # En Linux / macOS:
   source .venv/bin/activate
   ```

3. Instalar dependencias y arrancar el servidor local:
   ```bash
   pip install -r requirements.txt
   python run.py
   ```

Una vez iniciado, abre `http://127.0.0.1:5000` en el navegador. Al ejecutarse por primera vez, la aplicación genera automáticamente la base de datos SQLite en la carpeta `instance/` con los registros de ejemplo.

### Credenciales de prueba

Se recomienda modificar estas claves desde la opción *Cambiar contraseña* una vez dentro del sistema:

| Usuario | Contraseña | Rol asignado |
| :--- | :--- | :--- |
| `admin` | `Admin#2026` | Administrador (gestión de usuarios y sistema) |
| `oficial` | `Oficial#2026` | Oficial de seguridad (lectura y edición del SGSI) |
| `auditor` | `Auditor#2026` | Auditor interno (solo lectura y bitácora) |

Si necesitas restaurar la base de datos a su estado original en cualquier momento, ejecuta:
```bash
flask --app run reset-db
```

## Ejecución de pruebas

El proyecto cuenta con una suite de 31 pruebas automatizadas que cubren cálculos de riesgo, restricciones de la SoA, autenticación, bloqueo por fuerza bruta, validación CSRF, cabeceras de seguridad y permisos por rol:

```bash
pip install -r requirements-dev.txt
python -m pytest -v
```

## Organización del proyecto

```text
sgsi-ips/
├── run.py                  Punto de entrada del servidor Flask
├── requirements.txt        Dependencias de ejecución
├── requirements-dev.txt    Dependencias de pruebas (pytest)
├── sgsi_app/
│   ├── __init__.py         Inicialización de la app y configuración de seguridad
│   ├── db.py               Definición de tablas SQLite y carga inicial
│   ├── seed_data.py        Catálogo de 93 controles (Anexo A) y datos simulados
│   ├── logica.py           Reglas de negocio y validaciones del SGSI
│   ├── seguridad.py        Autenticación, control de roles, CSRF y bitácora
│   ├── vistas.py           Controladores y rutas de la interfaz web
│   ├── templates/          Plantillas HTML (Jinja2)
│   └── static/             Hojas de estilo y scripts de cliente
├── docs/                   Diagramas de arquitectura, ER, Scrum y capturas
└── tests/                  Pruebas unitarias y de integración
```

## Enfoque de desarrollo

La construcción del prototipo se organizó en 4 sprints bajo el marco de trabajo **Scrum**, incorporando actividades de seguridad en cada iteración (definición de requisitos de seguridad, diseño de controles, codificación segura y verificación mediante pruebas automatizadas). Los detalles completos se encuentran documentados en el informe del proyecto.
