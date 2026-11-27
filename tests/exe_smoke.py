"""Run a built Windows EXE against an isolated temporary database and share root."""
import argparse
import http.cookiejar
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import urllib.request

from playwright.sync_api import sync_playwright


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--exe", type=Path, default=Path(__file__).resolve().parent.parent / "dist" / "HttpServer.exe")
    exe = parser.parse_args().exe.resolve()
    if not exe.is_file():
        raise SystemExit(f"EXE not found: {exe}")

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    with tempfile.TemporaryDirectory(prefix="httpserver-exe-smoke-") as temporary:
        root = Path(temporary)
        data = root / "data"
        share = root / "share"
        data.mkdir()
        share.mkdir()
        (share / "hello.txt").write_text("packaged share works", encoding="utf-8")
        env = os.environ.copy()
        env.update(HTTPSERVER_DATA_DIR=str(data), PORT=str(port), HTTPSERVER_NO_DIALOG="1")
        with (root / "stdout.log").open("w", encoding="utf-8") as stdout, \
                (root / "stderr.log").open("w", encoding="utf-8") as stderr:
            process = subprocess.Popen([str(exe)], cwd=str(exe.parent), env=env,
                                       stdout=stdout, stderr=stderr,
                                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
            base = f"http://127.0.0.1:{port}"

            def request(url, method="GET", body=None, headers=None):
                payload = None if body is None else json.dumps(body).encode()
                req = urllib.request.Request(url, data=payload,
                    headers={"Content-Type": "application/json", **(headers or {})}, method=method)
                with opener.open(req, timeout=10) as response:
                    return response.read(), response.headers.get("Content-Type", "")

            try:
                health = None
                for _ in range(90):
                    if process.poll() is not None:
                        break
                    try:
                        health = json.loads(request(base + "/api/health")[0])
                        break
                    except Exception:
                        time.sleep(1)
                if health is None:
                    raise RuntimeError("EXE did not become ready")
                login = json.loads(request(base + "/api/login", "POST",
                    {"username": "admin", "password": "admin123"})[0])
                headers = {"Authorization": "Bearer " + login["token"]}
                added = json.loads(request(base + "/api/admin/share-roots", "POST",
                    {"name": "Smoke", "path": str(share)}, headers)[0])
                created = json.loads(request(base + "/api/shares", "POST",
                    {"path": f"r/{added['id']}/hello.txt", "expires_in_hours": 1,
                     "max_accesses": 2, "allow_download": True}, headers)[0])
                token = created["url"].rsplit("/", 1)[-1]
                public = json.loads(request(base + f"/api/public/shares/{token}")[0])
                downloaded = request(base + f"/api/public/shares/{token}/download")[0]
                page = request(created["url"])[0].decode("utf-8")
                script = request(base + "/static/share.js")[0].decode("utf-8")
                with sync_playwright() as playwright:
                    browser = playwright.chromium.launch(channel="msedge", headless=True)
                    admin_page = browser.new_page(viewport={"width": 1280, "height": 800})
                    admin_page.goto(base + "/files")
                    admin_page.fill('#loginForm input[name="username"]', "admin")
                    admin_page.fill('#loginForm input[name="password"]', "admin123")
                    admin_page.click('#loginForm button[type="submit"]')
                    admin_page.wait_for_selector(".healthbar", timeout=15000)
                    admin_page.locator('[data-action="share"]').first.click()
                    admin_page.click('#shareForm button[type="submit"]')
                    admin_page.wait_for_selector("#shareLinkValue", timeout=15000)
                    ui_url = admin_page.locator("#shareLinkValue").input_value()
                    public_page = browser.new_page(viewport={"width": 1000, "height": 800})
                    public_page.goto(ui_url)
                    public_page.get_by_text("hello.txt", exact=True).wait_for(timeout=15000)
                    public_page.locator('[data-view="hello.txt"]').click()
                    public_page.locator("#previewBody pre").wait_for(timeout=10000)
                    ui_preview_ok = "packaged share works" in public_page.locator("#previewBody").inner_text()
                    qr_visible = admin_page.locator("img.shareqr").is_visible()
                    browser.close()
                results = {
                    "version": health["version"],
                    "public_file": public["name"],
                    "download_ok": downloaded == b"packaged share works",
                    "share_page_ok": "share.js" in page,
                    "share_script_ok": "async function load" in script,
                    "qr_ok": created["qr_data_url"].startswith("data:image/svg+xml;base64,"),
                    "ui_share_ok": ui_preview_ok and qr_visible,
                }
                print(json.dumps(results, ensure_ascii=False, indent=2))
                if health["version"] != "1.5.0.0" or not all(
                    results[key] for key in ("download_ok", "share_page_ok", "share_script_ok", "qr_ok", "ui_share_ok")
                ):
                    raise SystemExit("Packaged EXE smoke check failed")
            finally:
                if os.name == "nt":
                    # PyInstaller's one-file launcher starts a child; terminate the whole tree
                    # so its log handle is released before TemporaryDirectory cleanup.
                    subprocess.run(["taskkill", "/PID", str(process.pid), "/T", "/F"],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
                elif process.poll() is None:
                    process.terminate()
                try:
                    process.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


if __name__ == "__main__":
    main()
