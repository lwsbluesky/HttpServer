"""Smoke-test the packaged executable with the restored one-click share UI."""
import argparse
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
        with (root / "stdout.log").open("w", encoding="utf-8") as stdout, (root / "stderr.log").open("w", encoding="utf-8") as stderr:
            process = subprocess.Popen([str(exe)], cwd=str(exe.parent), env=env, stdout=stdout, stderr=stderr,
                                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            base = f"http://127.0.0.1:{port}"
            def request(url, method="GET", body=None, headers=None):
                payload = None if body is None else json.dumps(body).encode()
                req = urllib.request.Request(url, data=payload,
                    headers={"Content-Type": "application/json", **(headers or {})}, method=method)
                with urllib.request.urlopen(req, timeout=10) as response:
                    return response.read()
            try:
                health = None
                for _ in range(90):
                    if process.poll() is not None:
                        break
                    try:
                        health = json.loads(request(base + "/api/health"))
                        break
                    except Exception:
                        time.sleep(1)
                if health is None:
                    raise RuntimeError("EXE did not become ready")
                login = json.loads(request(base + "/api/login", "POST", {"username": "admin", "password": "admin123"}))
                headers = {"Authorization": "Bearer " + login["token"]}
                added = json.loads(request(base + "/api/admin/share-roots", "POST", {"name": "Smoke", "path": str(share)}, headers))
                listing = json.loads(request(base + f"/api/files?path=r/{added['id']}", headers=headers))
                with sync_playwright() as playwright:
                    browser = playwright.chromium.launch(channel="msedge", headless=True)
                    context = browser.new_context(viewport={"width": 1440, "height": 900}, permissions=["clipboard-read", "clipboard-write"])
                    page = context.new_page()
                    page.goto(base + "/files")
                    page.fill('#loginForm input[name="username"]', "admin")
                    page.fill('#loginForm input[name="password"]', "admin123")
                    page.click('#loginForm button[type="submit"]')
                    page.wait_for_selector('.healthbar', timeout=15000)
                    page.wait_for_selector('[data-action="share"]', timeout=15000)
                    page.locator('[data-action="share"]').first.click()
                    page.wait_for_timeout(500)
                    share_notice = page.locator('#notice').inner_text()
                    user_form_ok = False
                    page.locator('[data-action="nav"][data-value="admin"]').click()
                    page.wait_for_selector('[data-action="user"]', timeout=10000)
                    diagnostics = page.locator('[data-action="diagnostics"]').bounding_box()
                    sessions = page.locator('h2', has_text="在线会话").bounding_box()
                    password = page.locator('.user-panel [data-action="password"]').bounding_box()
                    assert diagnostics["y"] > sessions["y"] and diagnostics["y"] > password["y"] + password["height"]
                    assert page.locator('section.card h2').inner_text() == "诊断工具"
                    session_button = page.locator('[data-action="revoke"]').first
                    assert session_button.evaluate("button=>Math.abs(button.getBoundingClientRect().right-button.parentElement.getBoundingClientRect().right)<2")
                    page.locator('[data-action="user"]').first.click()
                    page.wait_for_selector('#userForm .usergrid', timeout=10000)
                    user_form_ok = page.locator('#userForm .usergrid .input').count() == 3 and page.locator('#userForm input[name="share"]').count() == 1
                    page.select_option('#userForm select[name="role"]', "admin")
                    assert page.locator('#userForm .checkgrid input:checked').count() == 5
                    page.keyboard.press("Escape")
                    page.locator('.user-panel [data-action="logout"]').click()
                    page.wait_for_selector('#loginForm')
                    page.fill('#loginForm input[name="username"]', "guest")
                    page.fill('#loginForm input[name="password"]', "guest123")
                    page.click('#loginForm button[type="submit"]')
                    page.wait_for_selector('#uploadFiles', state="attached")
                    sent = []
                    page.on("request", lambda req: sent.append(req.url) if "/api/files/upload?" in req.url or "/api/files/folders" in req.url else None)
                    page.locator('#uploadFiles').set_input_files({"name": "denied.txt", "mimeType": "text/plain", "buffer": b"denied"})
                    page.wait_for_function("document.querySelector('#notice').textContent==='上传文件权限不足，请联系管理员'")
                    page.evaluate("async()=>{const file=new File(['a'],'a.txt');Object.defineProperty(file,'webkitRelativePath',{value:'folder/a.txt'});await uploadFiles([file,file])}")
                    assert page.locator('#notice').inner_text() == "上传文件夹功能不足，请联系管理员"
                    assert not sent
                    browser.close()
                results = {
                    "version": health["version"],
                    "file_list_ok": any(item["name"] == "hello.txt" and item["can_share"] for item in listing["items"]),
                    "share_button_ok": "分享链接已复制到剪贴板" in share_notice,
                    "user_form_ok": user_form_ok,
                    "diagnostics_layout_ok": True,
                    "admin_auto_permissions_ok": True,
                    "upload_denial_stops_batch_ok": True,
                }
                print(json.dumps(results, ensure_ascii=False, indent=2))
                if health["version"] != "1.5.1.0" or not all(results[k] for k in ("file_list_ok", "share_button_ok", "user_form_ok")):
                    raise SystemExit("Packaged EXE smoke check failed")
            finally:
                if os.name == "nt":
                    subprocess.run(["taskkill", "/PID", str(process.pid), "/T", "/F"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
                elif process.poll() is None:
                    process.terminate()
                try:
                    process.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


if __name__ == "__main__":
    main()
