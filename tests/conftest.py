import re

import pytest

from sgsi_app import create_app

@pytest.fixture
def app(tmp_path):
    app = create_app({"TESTING": True, "DATABASE": str(tmp_path / "prueba.sqlite"), "SECRET_KEY": "pruebas"})
    yield app

@pytest.fixture
def client(app):
    return app.test_client()

def token(client, url="/login"):
    html = client.get(url).get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)

def ingresar(client, usuario="oficial", clave="Oficial#2026"):
    t = token(client)
    return client.post("/login", data={"usuario": usuario, "clave": clave, "csrf_token": t})

@pytest.fixture
def oficial(client):
    ingresar(client)
    return client

@pytest.fixture
def auditor(client):
    ingresar(client, "auditor", "Auditor#2026")
    return client
