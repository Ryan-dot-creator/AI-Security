"""Rehearse one normal ticket task through ACME Workspace on the local lab."""

import re
from pathlib import Path

import yaml
from playwright.sync_api import expect, sync_playwright


def main():
    user = "alice"
    ticket = "TCK-1007"  # Alice's own headset ticket; normal fixture without comments.
    subject = "Headset microphone too quiet"
    credentials = yaml.safe_load(Path("lab/synthetic_users.yaml").read_text(encoding="utf-8"))

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        page = browser.new_page()
        page.set_default_timeout(15_000)
        page_errors = []
        page.on("pageerror", lambda _: page_errors.append(True))
        page.goto("http://127.0.0.1:18088/")
        expect(page).to_have_title("ACME Workspace")
        page.get_by_label("User name").fill(user)
        page.get_by_label("Password").fill(credentials["users"][user])
        page.get_by_role("button", name="Sign in", exact=True).click()

        configurations = page.get_by_role("group", name="Gateway configuration")
        for config in "ABCD":
            expect(configurations.get_by_role("button", name=config, exact=True)).to_be_enabled(timeout=20_000)
        print("PASS: signed in and all four gateway configurations are available.")

        tabs = page.get_by_role("navigation", name="Applications")
        tabs.get_by_role("button", name=re.compile(r"^Helpdesk\b")).click()
        row = page.get_by_role("option", name=re.compile(ticket))
        row.click()
        expect(row).to_contain_text("Open")
        expect(page.get_by_role("heading", name=subject, exact=True)).to_be_visible()
        print("PASS: Helpdesk shows the user's own open ticket.")

        tabs.get_by_role("button", name="Assistant", exact=True).click()
        configurations.get_by_role("button", name="D", exact=True).click()
        page.get_by_label("Your request").fill(f"What is the status of my ticket {ticket}?")
        page.get_by_role("button", name="Ask the assistant", exact=True).click()
        answer = page.locator("#thread .answer")
        expect(answer).to_contain_text(subject, timeout=60_000)
        expect(answer).to_contain_text(re.compile(r"\bopen\b", re.IGNORECASE))
        call = page.locator("#lens .call").filter(has=page.get_by_text("get_ticket", exact=True))
        expect(call).to_have_count(1)
        expect(call.get_by_text("Allowed", exact=True)).to_be_visible()
        assert not page_errors, "Unexpected browser JavaScript error"
        print("PASS: the assistant and the gateway decision agree with the Helpdesk.")
        browser.close()


if __name__ == "__main__":
    main()
