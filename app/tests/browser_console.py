import os
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

URL = os.environ.get("CONSOLE_URL", "http://127.0.0.1:8091/")
OUTPUT = Path(".run/console-screenshots")
OUTPUT.mkdir(exist_ok=True)


def ready(page, heading):
    expect(page.get_by_role("heading", name=heading, exact=True)).to_be_visible()
    expect(page.locator("#view")).to_have_attribute("aria-busy", "false")


def capture(page, name):
    page.evaluate("document.activeElement.blur(); window.scrollTo(0, 0)")
    page.screenshot(path=OUTPUT / f"{name}.png", full_page=True, animations="disabled")


with sync_playwright() as playwright:
    browser = playwright.chromium.launch(channel="chrome")
    page = browser.new_page(viewport={"width": 1440, "height": 1000}, device_scale_factor=1)
    errors = []
    page.on("pageerror", lambda exception: errors.append(str(exception)))
    page.on("console", lambda event: errors.append(event.text) if event.type == "error" else None)
    page.goto(URL)
    ready(page, "Security overview")
    expect(page.get_by_label("Evidence dataset")).to_have_value("archive")
    expect(page.get_by_text("Baseline", exact=True)).to_be_visible()
    expect(page.get_by_text("Hardened", exact=True)).to_be_visible()
    capture(page, "overview")
    page.get_by_label("Evidence dataset").select_option("local")
    page.reload()
    ready(page, "Security overview")
    expect(page.get_by_label("Evidence dataset")).to_have_value("local")
    page.get_by_label("Evidence dataset").select_option("archive")

    page.get_by_role("navigation").get_by_role("link", name="Release pipeline").click()
    ready(page, "Release pipeline")
    expect(page.get_by_text("Test image · publish refused")).to_be_visible()
    expect(page.get_by_text("Degraded dependency scanning", exact=False)).to_have_count(2)
    search = page.get_by_label("Search gate findings")
    search.fill("absence-of-this-rule")
    expect(page.get_by_text("No records match these filters.")).to_be_visible()
    page.get_by_role("button", name="Clear filters").click()
    expect(search).to_be_focused()
    expect(search).to_have_value("")
    page.get_by_role("button", name="Severity", exact=True).click()
    expect(page.get_by_role("columnheader", name="Severity")).to_have_attribute("aria-sort", "ascending")
    page.get_by_role("button", name="Severity").click()
    expect(page.get_by_role("columnheader", name="Severity")).to_have_attribute("aria-sort", "descending")
    page.get_by_label("Action", exact=True).select_option("BLOCK")
    table = page.get_by_role("region", name="Gate findings table")
    expect(table.get_by_text("No records match these filters.")).to_be_visible()
    page.get_by_label("Action", exact=True).select_option("WARN")
    warnings = table.locator("tbody .badge").all_text_contents()
    assert warnings and set(warnings) == {"WARN"}
    page.get_by_role("button", name="Clear filters").click()
    if page.get_by_role("button", name="Next").is_enabled():
        page.get_by_role("button", name="Next").click()
        expect(page.get_by_text("11–", exact=False)).to_be_visible()
        page.get_by_role("button", name="Previous").click()
    opener = table.get_by_role("button", name="Inspect", exact=False).first
    opener.click()
    expect(page.get_by_role("dialog")).to_be_visible()
    expect(page.get_by_role("button", name="Close details")).to_be_focused()
    page.keyboard.press("Escape")
    expect(page.get_by_role("dialog")).not_to_be_visible()
    expect(opener).to_be_focused()
    capture(page, "pipeline")

    page.get_by_role("navigation").get_by_role("link", name="Cluster audit").click()
    ready(page, "Cluster audit")
    page.get_by_label("Result", exact=True).first.select_option("FAIL")
    controls = page.get_by_role("region", name="CIS controls table")
    expect(controls.locator("tbody .badge")).to_have_text(["FAIL"])
    controls.get_by_role("button", name="Inspect", exact=False).click()
    expect(page.get_by_role("dialog")).to_contain_text("Scored")
    page.get_by_role("button", name="Close details").click()
    expect(page.get_by_role("dialog")).not_to_be_visible()
    page.get_by_label("Result", exact=True).first.select_option("")
    controls_panel = page.locator("section").filter(has=page.get_by_role("heading", name="CIS controls", exact=True))
    controls_panel.get_by_role("button", name="Next").click()
    expect(controls_panel.get_by_text("11–20 of ", exact=False)).to_be_visible()
    controls_panel.get_by_role("button", name="Previous").click()
    expect(controls_panel.get_by_text("1–10 of ", exact=False)).to_be_visible()
    expect(page.get_by_role("heading", name="Kubernetes verification")).to_be_visible()
    capture(page, "audit")

    page.get_by_role("navigation").get_by_role("link", name="Runtime detection").click()
    ready(page, "Runtime detection")
    priority = page.get_by_role("button", name="Warning", exact=True)
    priority.click()
    expect(priority).to_have_attribute("aria-pressed", "true")
    expect(page.get_by_label("Priority", exact=True)).to_have_value("Warning")
    page.get_by_role("button", name="Clear filters").click()
    expect(priority).to_have_attribute("aria-pressed", "false")
    page.get_by_label("From (UTC)").fill("2026-12-06")
    page.get_by_label("Through (UTC)").fill("2026-12-05")
    expect(page.get_by_text("The end date must be on or after the start date.")).to_be_visible()
    page.get_by_label("From (UTC)").fill("2026-12-05")
    expect(page.get_by_role("region", name="Falco alerts table").get_by_role("button", name="Inspect", exact=False).first).to_be_visible()
    page.get_by_role("button", name="Clear filters").click()
    page.get_by_role("button", name="Refresh").click()
    ready(page, "Runtime detection")
    capture(page, "runtime")

    for width in (1024, 768, 390, 320):
        page.set_viewport_size({"width": width, "height": 844})
        for route in ("overview", "pipeline", "audit", "runtime"):
            page.goto(URL + "#" + route)
            expect(page.locator("#view")).to_have_attribute("aria-busy", "false")
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), (width, route)
    page.set_viewport_size({"width": 390, "height": 844})
    page.get_by_role("button", name="Toggle navigation").click()
    expect(page.get_by_role("navigation")).to_be_visible()
    page.keyboard.press("Escape")
    expect(page.get_by_role("button", name="Toggle navigation")).to_be_focused()
    page.get_by_role("button", name="Toggle navigation").click()
    page.get_by_role("navigation").get_by_role("link", name="Overview").click()
    ready(page, "Security overview")
    expect(page.get_by_role("navigation")).not_to_be_visible()
    capture(page, "mobile")
    assert not errors, errors

    pattern = "**/api/console/snapshot/archive"
    page.route(pattern, lambda route: route.abort())
    page.get_by_role("button", name="Refresh").click()
    expect(page.get_by_role("alert")).to_contain_text("could not load this dataset")
    expect(page.get_by_text("77 passed", exact=True)).not_to_be_visible()
    page.unroute(pattern)
    page.get_by_role("button", name="Refresh").click()
    ready(page, "Security overview")
    expect(page.get_by_text("Baseline", exact=True)).to_be_visible()
    print("Browser checks passed: all four pages, archive persistence, filtering, sorting, paging, details, dates, refresh recovery and responsive navigation.")
