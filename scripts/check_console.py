"""Optional local browser acceptance check with a running control and lab events."""

import csv
import json
import secrets
import socket
import tempfile
import threading
import time
from pathlib import Path

import uvicorn
from console import HOME, application
from playwright.sync_api import sync_playwright


def main():
    with socket.socket() as sock, tempfile.TemporaryDirectory() as tmp:
        sock.bind(("127.0.0.1", 0))
        authority = f"127.0.0.1:{sock.getsockname()[1]}"
        ticket = secrets.token_urlsafe(32)
        app = application(authority, ticket, HOME / "secrets/read_token")
        server = uvicorn.Server(uvicorn.Config(app, access_log=False, log_level="error"))
        thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        thread.start()
        try:
            for _ in range(100):
                if server.started:
                    break
                time.sleep(0.02)
            with sync_playwright() as pw:
                browser = pw.chromium.launch(executable_path="/usr/bin/chromium")
                page = browser.new_page()
                page.set_default_timeout(6000)
                errors = []
                page.on("pageerror", lambda e: errors.append(e))
                page.goto(f"http://{authority}/#{ticket}")
                page.select_option("#range", "1440")
                page.locator("#feed button").first.wait_for()
                assert ticket not in page.url
                page.locator("#delivery").filter(has_text="reported").wait_for()
                page.click("#pause")
                page.locator("#reportList button").first.click()
                page.locator("#case .milestones:not(.stages)").wait_for()
                with page.expect_download() as report_download:
                    page.locator("#case button", has_text="Save report").click()
                report_download.value.save_as(Path(tmp) / "report.json")
                case = json.loads((Path(tmp) / "report.json").read_text())
                assert case["campaign"]["root"] == case["session_id"]
                assert case["campaign"]["actor_identity"] == "not_established"
                assert "similar_workflows" in case
                assert case["report"]["device_identity"] == "not_established"
                assert case["report"]["timeline"] and "local_accounts" not in case
                assert "lab" not in case and "sightings" not in case
                page.locator("#case .milestones:not(.stages) button:enabled").first.click()
                page.locator("#timeline details[open]").first.wait_for()
                page.click("#close")
                page.locator("#feed button").first.click()
                page.locator("details").first.wait_for()
                page.click("#play")
                page.locator("details[open]").first.wait_for()
                for ext in ("json", "csv"):
                    with page.expect_download() as download:
                        page.click("#" + ext)
                    download.value.save_as(Path(tmp) / ext)
                rows = json.loads((Path(tmp) / "json").read_text())
                with (Path(tmp) / "csv").open() as f:
                    table = list(csv.DictReader(f))
                assert rows and len(table) == len(rows)
                assert [json.loads(r["data"]) for r in table] == [e["data"] for e in rows]
                assert len({r["session_id"] for r in rows}) == 1
                # Exercise a file-only panel even on hosts without recent attachment activity.
                page.evaluate("""() => showBehavior({
                    outcomes:0, sequences:[], attachments:{
                        counts:{download:1}, recent:[{
                            name:"access-review.json",mode:"download",event:rows[0].id
                        }]
                    }
                })""")
                page.locator("#behavior button").filter(has_text="File response").click()
                assert page.locator("#timeline details").first.get_attribute("open") is not None
                assert "access-review.json" in page.locator("#behavior").inner_text()
                page.click("#close")
                if page.locator("#matches").is_visible():
                    page.locator("#recentLinks button").first.click()
                    page.locator("#sessionLinks button:enabled").first.wait_for()
                    page.locator("#campaign button:enabled").first.wait_for()
                    # Reopen before the asynchronous close event can invalidate the next load.
                    page.evaluate('() => { $("detail").close(); openSession(session); }')
                    page.locator("#campaign button:enabled").first.wait_for()
                    origin = page.locator("#label").inner_text()
                    page.locator("#sessionLinks button:enabled").first.click()
                    page.locator("#sessionLinks button:enabled").first.wait_for()
                    assert page.locator("#label").inner_text() != origin
                    page.click("#close")
                page.fill("#filter", "lab-behavior-recover")
                if page.locator("#feed button").count():
                    page.locator("#feed button").first.click()
                    page.locator("#behavior button").first.wait_for()
                    for button in page.locator("#behavior button").all():
                        if button.is_disabled():
                            continue
                        button.click()
                        expected = int(button.inner_text().rsplit("#", 1)[1])
                        opened = page.locator("#timeline details[open] pre")
                        assert expected in [
                            json.loads(e.text_content())["id"] for e in opened.all()
                        ]
                    page.click("#close")
                page.fill("#filter", "")
                page.click("#history")
                page.locator("#state").filter(has_text="History").wait_for()
                page.evaluate("""() => {
                    events=[{kind:'network.request',session_id:'abc',observed_at:'',data:{
                        path:'<img src=x onerror=alert(1)>',submitted:{command:'=123'}
                    }}];
                    feed();
                }""")
                assert page.locator("#feed img").count() == 0
                assert "<img" in page.locator("#feed").inner_text()
                # Offline fixture only. Do not send fabricated activity to the sensor.
                page.evaluate("""() => {
                  page={has_more:false};
                  rows=[
                    {kind:"network.request",id:1,request_id:"a",data:{headers:{"user-agent":"iPhone CriOS/1"}}},
                    {kind:"canary.issued",id:2,request_id:"b",data:{}},
                    {kind:"canary.reused",id:3,request_id:"c",data:{}},
                    {kind:"network.request",id:4,request_id:"c",data:{}},
                    {kind:"network.request",id:5,request_id:"d",data:{}}
                  ];
                  sightings=[{id:1,alias:"abc123abc123",locally_administered:true,
                              earlier:[{session:"0000000000000000",time:123456789}]}];
                  showLab("active");
                }""")
                simulation = page.locator("#lab").text_content()
                assert "Level 5" in simulation and "1 later request would" in simulation
                assert "iPhone · Chrome" in simulation and "abc123abc123" in simulation
                assert page.locator("#lab .visit").count() == 1
                assert not errors
                browser.close()
        finally:
            server.should_exit = True
            thread.join(5)
    print("Live dashboard, replay and both exports passed")


if __name__ == "__main__":
    main()
