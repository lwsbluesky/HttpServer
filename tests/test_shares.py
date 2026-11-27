# -*- coding: utf-8 -*-
"""Temporary-share API tests; all files and databases live under pytest temp paths."""
import base64
import io
import os
import sys
import tempfile
import zipfile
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
    (root / "hello.txt").write_text("share content", encoding="utf-8")
    folder = root / "folder"
    (folder / "nested").mkdir(parents=True)
    (folder / "nested" / "inside.txt").write_text("inside target", encoding="utf-8")
    (root / ".secret.txt").write_text("must not appear", encoding="utf-8")
    with server.database() as c:
        root_id = c.execute("INSERT INTO share_roots(name,path) VALUES('测试目录',?)", (str(root),)).lastrowid
    with server.LOCK:
        server.LOGIN_FAILURES.clear()
        server.SEARCH_CACHE.clear()
    with TestClient(server.app, raise_server_exceptions=False) as client:
        admin_token = client.post("/api/login", json={"username": "admin", "password": ADMIN_PASSWORD}).json()["token"]
        guest_token = client.post("/api/login", json={"username": "guest", "password": GUEST_PASSWORD}).json()["token"]
        yield {"client": client, "root": root, "root_id": root_id,
               "admin": {"Authorization": "Bearer " + admin_token},
               "guest": {"Authorization": "Bearer " + guest_token}}
    handler.close()
    server.LOGGER.removeHandler(handler)


def create_share(env, path="hello.txt", **options):
    value = {"path": f"r/{env['root_id']}/{path}" if path else f"r/{env['root_id']}", **options}
    response = env["client"].post("/api/shares", headers=env["admin"], json=value)
    assert response.status_code == 200, response.text
    result = response.json()
    return result, result["url"].rsplit("/", 1)[-1]


def test_file_share_has_qr_and_public_preview_download(env):
    result, token = create_share(env)
    assert result["url"].endswith("/s/" + token)
    qr = base64.b64decode(result["qr_data_url"].split(",", 1)[1])
    assert qr.startswith(b"<?xml") and b"<svg" in qr
    public_page = env["client"].get("/s/" + token)
    assert public_page.status_code == 200 and "文件分享" in public_page.text

    response = env["client"].get(f"/api/public/shares/{token}")
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["name"] == "hello.txt" and body["type"] == "file"
    assert body["access_count"] == 1 and "root" not in str(body)
    assert str(env["root"]) not in response.text
    assert env["client"].get(f"/api/public/shares/{token}/view").json()["content"] == "share content"
    download = env["client"].get(f"/api/public/shares/{token}/download")
    assert download.status_code == 200 and download.content == b"share content"
    assert env["client"].get(f"/api/public/shares/{token}?path=../folder").status_code in (400, 404)
    listing = env["client"].get("/api/shares", headers=env["admin"]).json()
    assert listing[0]["id"] == result["id"] and listing[0]["access_count"] == 1
    assert "url" not in listing[0] and "target_path" not in listing[0]


def test_folder_share_is_scoped_and_downloads_only_its_contents(env):
    result, token = create_share(env, "folder", max_accesses=3)
    opened = env["client"].get(f"/api/public/shares/{token}")
    assert opened.status_code == 200
    assert [entry["name"] for entry in opened.json()["entries"]] == ["nested"]
    nested = env["client"].get(f"/api/public/shares/{token}?path=nested")
    assert nested.status_code == 200
    assert [entry["name"] for entry in nested.json()["entries"]] == ["inside.txt"]
    traversal = env["client"].get(f"/api/public/shares/{token}?path=../hello.txt")
    assert traversal.status_code in (400, 404)
    outside = env["client"].get(f"/api/public/shares/{token}/download?path=../../hello.txt")
    assert outside.status_code in (400, 404)
    archive = env["client"].get(f"/api/public/shares/{token}/download")
    assert archive.status_code == 200
    with zipfile.ZipFile(io.BytesIO(archive.content)) as zipped:
        assert zipped.namelist() == ["nested/inside.txt"]
        assert zipped.read("nested/inside.txt") == b"inside target"
    assert env["client"].get(f"/api/public/shares/{token}").json()["access_count"] == 1


def test_password_use_limit_and_download_switch(env):
    result, token = create_share(env, password="letmein", max_accesses=1, allow_download=False)
    client = env["client"]
    assert client.get(f"/api/public/shares/{token}").status_code == 401
    assert client.post(f"/api/public/shares/{token}/unlock", json={"password": "wrong"}).status_code == 401
    unlocked = client.post(f"/api/public/shares/{token}/unlock", json={"password": "letmein"})
    assert unlocked.status_code == 200 and "httponly" in unlocked.headers["set-cookie"].lower()
    assert client.get(f"/api/public/shares/{token}").status_code == 200
    assert client.get(f"/api/public/shares/{token}/view").status_code == 200
    assert client.get(f"/api/public/shares/{token}/download").status_code == 403
    name = "hs_share_" + result["id"]
    visitor_cookie = client.cookies.get(name)
    client.cookies.clear()
    exhausted = client.get(f"/api/public/shares/{token}")
    assert exhausted.status_code == 410
    client.cookies.set(name, visitor_cookie)
    assert client.get(f"/api/public/shares/{token}").status_code == 200
    status = client.get("/api/shares", headers=env["admin"]).json()[0]["status"]
    assert status == "limit_reached"


def test_password_guess_lockout(env):
    _, token = create_share(env, password="secret-pass")
    client = env["client"]
    for _ in range(server.LOGIN_MAX_FAILURES):
        response = client.post(f"/api/public/shares/{token}/unlock", json={"password": "wrong"})
        assert response.status_code == 401
    blocked = client.post(f"/api/public/shares/{token}/unlock", json={"password": "wrong"})
    assert blocked.status_code == 429 and "Retry-After" in blocked.headers


def test_share_permission_revoke_and_expiry(env):
    client = env["client"]
    denied = client.post("/api/shares", headers=env["guest"], json={"path": f"r/{env['root_id']}/hello.txt"})
    assert denied.status_code == 403
    guest_id = next(row["id"] for row in client.get("/api/admin/users", headers=env["admin"]).json()
                    if row["username"] == "guest")
    acl_url = f"/api/admin/share-roots/{env['root_id']}/permissions/{guest_id}"
    assert client.put(acl_url, headers=env["admin"], json={"share": True, "browse": False}).status_code == 200
    denied_without_browse = client.post("/api/shares", headers=env["guest"], json={"path": f"r/{env['root_id']}/hello.txt"})
    assert denied_without_browse.status_code == 403
    assert client.put(acl_url, headers=env["admin"], json={"share": True, "browse": True}).status_code == 200
    created = client.post("/api/shares", headers=env["guest"], json={"path": f"r/{env['root_id']}/hello.txt"})
    assert created.status_code == 200
    share_id = created.json()["id"]
    token = created.json()["url"].rsplit("/", 1)[-1]
    assert client.delete(f"/api/shares/{share_id}", headers=env["admin"]).status_code == 200
    assert client.get(f"/api/public/shares/{token}").status_code == 410

    expired, expired_token = create_share(env)
    with server.database() as c:
        c.execute("UPDATE share_links SET expires_at=0 WHERE id=?", (expired["id"],))
    assert client.get(f"/api/public/shares/{expired_token}").status_code == 410


def test_changing_shared_root_revokes_links(env, tmp_path):
    result, token = create_share(env)
    replacement = tmp_path / "replacement-root"
    replacement.mkdir()
    response = env["client"].put(f"/api/admin/share-roots/{env['root_id']}", headers=env["admin"],
                                  json={"name": "新目录", "path": str(replacement)})
    assert response.status_code == 200, response.text
    assert env["client"].get(f"/api/public/shares/{token}").status_code == 410


def test_existing_database_permission_migration_adds_share_column(tmp_path, monkeypatch):
    data = tmp_path / "migration"
    data.mkdir()
    db = data / "legacy.db"
    with __import__("sqlite3").connect(db) as connection:
        connection.executescript("""
            CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password TEXT NOT NULL,
              role TEXT NOT NULL, can_browse INTEGER NOT NULL DEFAULT 1, can_download INTEGER NOT NULL DEFAULT 1,
              must_change_password INTEGER NOT NULL DEFAULT 0, can_rename INTEGER NOT NULL DEFAULT 0,
              can_delete INTEGER NOT NULL DEFAULT 0);
            CREATE TABLE share_roots(id INTEGER PRIMARY KEY, name TEXT NOT NULL, path TEXT UNIQUE NOT NULL);
            CREATE TABLE settings(key TEXT PRIMARY KEY,value TEXT NOT NULL);
            CREATE TABLE root_permissions(user_id INTEGER NOT NULL,root_id INTEGER NOT NULL,browse INTEGER NOT NULL,
              download INTEGER NOT NULL,upload INTEGER NOT NULL DEFAULT 0,modify INTEGER NOT NULL DEFAULT 0,
              "delete" INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(user_id,root_id));
            INSERT INTO users VALUES(1,'guest','hash','user',1,1,0,0,0);
            INSERT INTO share_roots VALUES(1,'root','C:/share');
            INSERT INTO root_permissions(user_id,root_id,browse,download) VALUES(1,1,1,1);
        """)
    monkeypatch.setattr(server, "DATA", data)
    monkeypatch.setattr(server, "DB", db)
    server.init_db()
    with server.database() as c:
        columns = {row[1] for row in c.execute("PRAGMA table_info(root_permissions)")}
        existing = c.execute("SELECT browse,download,share FROM root_permissions WHERE user_id=1").fetchone()
    assert "share" in columns and tuple(existing) == (1, 1, 0)
