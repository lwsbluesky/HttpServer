"""One-click sharing and user-level permission tests using isolated databases."""
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

from fastapi.testclient import TestClient
import pytest

PROJECT = Path(__file__).resolve().parent.parent
BOOTSTRAP = tempfile.TemporaryDirectory(prefix="httpserver-share-bootstrap-")
os.environ["HTTPSERVER_DATA_DIR"] = BOOTSTRAP.name
sys.path.insert(0, str(PROJECT))
import app as server

ADMIN_PASSWORD = "share-test-admin-password"
GUEST_PASSWORD = "share-test-guest-password"


@pytest.fixture(scope="session", autouse=True)
def close_bootstrap():
    yield
    for handler in server.LOGGER.handlers[:]:
        handler.close()
        server.LOGGER.removeHandler(handler)
    BOOTSTRAP.cleanup()


@pytest.fixture

def env(tmp_path, monkeypatch):
    data = tmp_path / "state"
    data.mkdir()
    temp = data / "tmp"
    temp.mkdir()
    monkeypatch.setattr(server, "DATA", data)
    monkeypatch.setattr(server, "DB", data / "httpserver.db")
    monkeypatch.setattr(server, "TEMP_DIR", temp)
    for handler in server.LOGGER.handlers[:]:
        handler.close()
        server.LOGGER.removeHandler(handler)
    handler = server.RotatingFileHandler(data / "httpserver.log", maxBytes=5 * 1024**2, backupCount=2, encoding="utf-8")
    server.LOGGER.addHandler(handler)
    server.init_db()
    with server.database() as c:
        c.execute("UPDATE users SET password=?,must_change_password=0 WHERE username='admin'",
                  (server.hash_password(ADMIN_PASSWORD),))
        c.execute("UPDATE users SET password=?,must_change_password=0 WHERE username='guest'",
                  (server.hash_password(GUEST_PASSWORD),))
    root = tmp_path / "share-root"
    root.mkdir()
    (root / "hello world.txt").write_text("share content", encoding="utf-8")
    with server.database() as c:
        root_id = c.execute("INSERT INTO share_roots(name,path) VALUES('测试目录',?)", (str(root),)).lastrowid
    with server.LOCK:
        server.SEARCH_CACHE.clear()
    with TestClient(server.app, raise_server_exceptions=False) as client:
        admin_token = client.post("/api/login", json={"username": "admin", "password": ADMIN_PASSWORD}).json()["token"]
        guest_token = client.post("/api/login", json={"username": "guest", "password": GUEST_PASSWORD}).json()["token"]
        yield {"client": client, "root": root, "root_id": root_id,
               "admin": {"Authorization": "Bearer " + admin_token},
               "guest": {"Authorization": "Bearer " + guest_token}}
    handler.close()
    server.LOGGER.removeHandler(handler)


def test_share_link_requires_user_permission_and_preserves_target_path(env):
    client = env["client"]
    path = f"r/{env['root_id']}/hello world.txt"
    before = client.get("/api/files", headers=env["guest"]).json()
    assert before["items"][0]["can_share"] is False
    denied = client.post("/api/share-link", headers=env["guest"], json={"path": path})
    assert denied.status_code == 403

    guest_id = next(row["id"] for row in client.get("/api/admin/users", headers=env["admin"]).json()
                    if row["username"] == "guest")
    payload = {"username": "guest", "password": "", "role": "user", "can_browse": True,
               "can_download": True, "can_share": True, "can_rename": False, "can_delete": False}
    assert client.put(f"/api/admin/users/{guest_id}", headers=env["admin"], json=payload).status_code == 200
    token = client.post("/api/login", json={"username": "guest", "password": GUEST_PASSWORD}).json()["token"]
    guest_headers = {"Authorization": "Bearer " + token}
    after = client.get(f"/api/files?path=r/{env['root_id']}", headers=guest_headers).json()
    assert next(item for item in after["items"] if item["name"] == "hello world.txt")["can_share"] is True
    created = client.post("/api/share-link", headers=guest_headers, json={"path": path})
    assert created.status_code == 200, created.text
    assert created.json()["url"].endswith(f"/files?path=r/{env['root_id']}/hello%20world.txt")


def test_admin_can_share_but_unbrowsable_files_cannot_be_linked(env):
    client = env["client"]
    path = f"r/{env['root_id']}/hello world.txt"
    allowed = client.post("/api/share-link", headers=env["admin"], json={"path": path})
    assert allowed.status_code == 200
    denied = client.post("/api/share-link", headers=env["guest"], json={"path": path})
    assert denied.status_code == 403
    invalid = client.post("/api/share-link", headers=env["admin"], json={"path": "r/99999/missing.txt"})
    assert invalid.status_code == 404


def test_user_share_permission_migrates_for_existing_database(tmp_path, monkeypatch):
    data = tmp_path / "migration"
    data.mkdir()
    db = data / "legacy.db"
    with sqlite3.connect(db) as connection:
        connection.executescript("""
            CREATE TABLE users(id INTEGER PRIMARY KEY,username TEXT UNIQUE NOT NULL,password TEXT NOT NULL,
              role TEXT NOT NULL,can_browse INTEGER NOT NULL DEFAULT 1,can_download INTEGER NOT NULL DEFAULT 1,
              must_change_password INTEGER NOT NULL DEFAULT 0,can_rename INTEGER NOT NULL DEFAULT 0,
              can_delete INTEGER NOT NULL DEFAULT 0);
            INSERT INTO users VALUES(1,'guest','hash','user',1,1,0,0,0);
        """)
    monkeypatch.setattr(server, "DATA", data)
    monkeypatch.setattr(server, "DB", db)
    server.init_db()
    with server.database() as connection:
        columns = {row[1] for row in connection.execute("PRAGMA table_info(users)")}
        value = connection.execute("SELECT can_share FROM users WHERE id=1").fetchone()[0]
    assert "can_share" in columns and value == 0
