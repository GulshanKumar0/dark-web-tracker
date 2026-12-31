"""Offline browser regression checks for the packaged dashboard and CSV viewer."""
from __future__ import annotations
import argparse
import functools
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
            browser = pw.chromium.launch(headless=True)
            try:
                local = browser.new_page(viewport={"width": 1440, "height": 1000})
                local.on("pageerror", lambda error: errors.append(str(error)))
                local.goto(base_url)
                expect(local.locator("#activity")).to_have_text("Ready")
                expect(local.locator("#api-summary")).to_contain_text("credentials configured")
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
                expect(viewer.locator(".top-right a")).to_have_attribute("href", "https://github.com/GulshanKumar0/dark-web-tracker/releases/download/windows-v1.7.1/IndiaCyberWatch.exe")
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
