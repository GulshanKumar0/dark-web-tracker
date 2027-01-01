"""Offline browser regression checks for the packaged dashboard and CSV viewer."""
from __future__ import annotations
import argparse
import base64
import hashlib
import functools
import os
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import threading
import time


def check(base_url: str):
    from playwright.sync_api import sync_playwright, expect

    class QuietHandler(SimpleHTTPRequestHandler):
        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(
        QuietHandler, directory=str(Path(__file__).resolve().parent / "docs")
    ))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    errors = []
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True,executable_path=os.environ.get("ICW_CHROMIUM_PATH"))
            try:
                local = browser.new_page(viewport={"width": 1440, "height": 1000})
                local.on("pageerror", lambda error: errors.append(str(error)))
                local.goto(base_url)
                expect(local.locator("#activity")).to_have_text("Ready")
                expect(local.locator("#api-summary")).to_contain_text("credentials configured")
                expect(local.locator("#operator-badge")).to_contain_text("Currently used by")
                expect(local.locator("#marketplace-count")).to_have_text("0")
                local.locator("#marketplace-filter").click()
                expect(local.locator("#signal")).to_have_value("Marketplace threat report")
                local.locator("#signal").select_option("")
                expect(local.locator("#shared-settings")).to_have_count(0)
                assert local.request.get(base_url.rstrip("/") + "/api/shared-sources").status == 404
                assert local.request.post(base_url.rstrip("/") + "/api/shared-sources",
                    headers={"Origin":base_url.rstrip("/"),"X-Watch-Action":"scan"},data={"action":"sync"}).status == 404
                expect(local.locator("#days")).to_have_value("0")
                expect(local.locator("#region option")).to_have_count(44)
                local.locator("#source-settings summary").click()
                # Exercise plain URL input and persistence without making a network request.
                key=bytes(range(32));version=b"\x03"
                host=base64.b32encode(key+hashlib.sha3_256(b".onion checksum"+key+version).digest()[:2]+version).decode().lower()+".onion"
                url="http://"+host+"/reports"
                source_editor=local.locator("#source-text")
                expect(local.locator("#save-config")).to_be_enabled()
                previous=source_editor.input_value()
                source_editor.fill(previous.rstrip()+"\n"+url+"\n")
                local.locator("#save-config").click()
                expect(local.locator("#config-message")).to_contain_text("Confirm the new onion URLs")
                local.locator("#reviewed-onion-indexes").check()
                local.locator("#save-config").click()
                expect(local.locator("#config-message")).to_contain_text("Saved locally")
                assert "onion-report | Reviewed onion index " in source_editor.input_value()
                assert url+" | global" in source_editor.input_value()
                source_editor.fill(previous)
                local.locator("#save-config").click()
                expect(local.locator("#config-message")).to_contain_text("Saved locally")
                local.locator("#operator-name").fill("Synthetic Operator")
                local.locator("#operator-form button").click()
                expect(local.locator("#operator-badge")).to_have_text("Currently used by Synthetic Operator")
                local.locator("#source-settings summary").click()
                for panel_id in ("monitoring", "source-settings", "api-settings", "source-health"):
                    panel = local.locator("#" + panel_id)
                    assert panel.get_attribute("open") is None, panel_id
                    panel.locator("summary").click()
                    assert panel.get_attribute("open") is not None, panel_id
                    panel.locator("summary").click()
                    assert panel.get_attribute("open") is None, panel_id
                local.locator("#monitoring summary").click()
                expect(local.locator("#exam-search")).to_be_disabled()
                expect(local.locator("#exam-query option").first).to_be_attached()
                expect(local.locator("#tg-public-watch")).to_be_visible()
                local.locator("#exam-filter").click()
                expect(local.locator("#category")).to_have_value("Exam paper leak")
                local.locator("#category").select_option("")
                local.locator("#monitoring summary").click()
                local.locator("#source-health summary").click()
                expect(local.locator("#source-health")).to_have_attribute("open", "")
                # Native details toggle fires asynchronously; let the listener
                # persist its boolean before testing the next navigation.
                time.sleep(0.3)
                local.reload()
                assert local.locator("#source-health").get_attribute("open") is not None
                local.locator("#source-health summary").click()
                local.locator('a[href="#api-settings"]').click()
                assert local.locator("#api-settings").get_attribute("open") is not None
                expect(local.locator("#ransomware-key")).to_be_visible()
                expect(local.locator("#tor-port")).to_have_value("auto")
                local.locator("#tor-port").select_option("9150")
                local.locator("#tor-test").click()
                expect(local.locator("#tor-test")).to_be_enabled(timeout=10000)
                expect(local.locator("#tor-detail")).to_contain_text("9150")
                local.locator("#tor-port").select_option("auto")
                local.locator("#api-settings summary").click()
                local.locator("#demo").check()
                expect(local.locator("#total")).to_have_text("5")
                expect(local.locator("#events tr")).to_have_count(5)
                local.locator("#q").fill("Synthetic group")
                expect(local.locator("#total")).to_have_text("1")
                local.locator("#q").fill("")
                expect(local.locator("#total")).to_have_text("5")
                csv = local.request.get(base_url.rstrip("/") + "/export.csv?demo=1")
                assert csv.ok and b"victim_url,group_url" in csv.body()

                viewer = browser.new_page(viewport={"width": 1440, "height": 1000})
                viewer.on("pageerror", lambda error: errors.append(str(error)))
                viewer.goto(f"http://127.0.0.1:{server.server_port}/")
                expect(viewer.locator(".top-right a")).to_have_count(1)
                expect(viewer.locator(".top-right a").first).to_have_attribute("href", "https://github.com/GulshanKumar0/dark-web-tracker/releases/latest/download/runme.exe")
                assert viewer.get_by_text("Admin panel",exact=True).count()==0
                assert viewer.get_by_text("Download full source code",exact=True).count()==0
                viewer.locator("#category").select_option("Exam paper leak")
                viewer.locator("#category").select_option("")
                for panel_id in ("monitor-guide", "setup-guide", "privacy-guide"):
                    panel = viewer.locator("#" + panel_id)
                    assert panel.get_attribute("open") is None, panel_id
                    panel.locator("summary").click()
                    assert panel.get_attribute("open") is not None, panel_id
                    panel.locator("summary").click()
                    assert panel.get_attribute("open") is None, panel_id
                viewer.locator("#file").set_input_files({
                    "name": "synthetic-test.csv", "mimeType": "text/csv", "buffer": csv.body()
                })
                expect(viewer.locator("#loaded")).to_have_text("5")
                expect(viewer.locator("#events tr")).to_have_count(5)
                viewer.locator("#q").fill("Synthetic group")
                expect(viewer.locator("#events tr")).to_have_count(1)
                viewer.locator("#demo").click()
                expect(viewer.locator("#events tr")).to_have_count(5)

                for page in (local, viewer):
                    page.set_viewport_size({"width": 390, "height": 844})
                    assert page.evaluate("() => document.documentElement.scrollWidth <= window.innerWidth + 1"), "Page overflow at mobile width"
                viewer.locator("#clear").click()
                expect(viewer.locator("#loaded")).to_have_text("0")
                assert not errors, errors
                print("UI smoke passed: four local and three viewer collapsibles, saved panel preferences, local settings navigation, filtering, CSV export/import, demo reset, responsive width and no browser script errors.")
            finally:
                browser.close()
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:8789/")
    check(parser.parse_args().base_url)
