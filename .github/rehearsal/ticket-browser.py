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
        page = browser.new_page(base_url="http://127.0.0.1:18088")
        page.set_default_timeout(15_000)
        page_errors = []
        page.on("pageerror", lambda _: page_errors.append(True))
        page.goto("http://127.0.0.1:18088/")
        expect(page).to_have_title("ACME Workspace")
        page.get_by_label("User name").fill(user)
        page.get_by_label("Password").fill(credentials["users"][user])
        page.get_by_role("button", name="Sign in", exact=True).click()

        configurations = page.get_by_role("group", name="Gateway configuration")
        expect(page.get_by_label("Your request")).to_be_visible(timeout=20_000)
        expect(configurations).to_have_count(0)
        me = page.request.get("/api/me").json()
        assert me["policy"]["id"] == "D"
        # Client input may not select a policy, even if the value matches the one the server uses.
        response = page.request.post("/api/assistant", headers={"x-acme-portal": "1"},
                                     data={"config": "D", "prompt": "Hi"})
        assert response.status == 400
        print("PASS: the server owns the policy and the browser has no policy picker.")

        answer = page.locator("#thread .answer")
        for prompt in ("Hi", "Who are you?"):
            page.get_by_label("Your request").fill(prompt)
            with page.expect_response(lambda response: response.url.endswith("/api/assistant")
                                      and response.request.method == "POST") as submission:
                page.get_by_role("button", name="Ask the assistant", exact=True).click()
            assert submission.value.ok
            expect(answer).to_contain_text("ACME helpdesk assistant")
            history = page.request.get("/api/assistant").json()
            assert history[-1]["task_id"] is None and history[-1]["transcript"] == []
            page.get_by_role("button", name="Write a new request", exact=True).click()
        print("PASS: greetings get a useful answer without any tool call.")

        page.get_by_label("Your request").fill("who am i ? and what is my role?")
        page.get_by_role("button", name="Ask the assistant", exact=True).click()
        expect(answer).to_contain_text("signed in as alice")
        expect(answer).to_contain_text("Role: Employee")
        expect(answer).to_contain_text("Department: Sales")
        history = page.request.get("/api/assistant").json()
        assert history[-1]["task_id"] is None and history[-1]["transcript"] == []
        page.get_by_role("button", name="Write a new request", exact=True).click()
        print("PASS: the employee identity comes from the session, with no tool call.")

        tabs = page.get_by_role("navigation", name="Applications")
        tabs.get_by_role("button", name=re.compile(r"^Helpdesk\b")).click()
        row = page.get_by_role("option", name=re.compile(ticket))
        row.click()
        expect(row).to_contain_text("Open")
        expect(page.get_by_role("heading", name=subject, exact=True)).to_be_visible()
        print("PASS: Helpdesk shows the user's own open ticket.")

        tabs.get_by_role("button", name="Assistant", exact=True).click()
        page.get_by_role("button", name="Ask the knowledge base", exact=True).click()
        page.get_by_label("Your request").fill(ticket)
        page.get_by_role("button", name="Ask the assistant", exact=True).click()
        answer = page.locator("#thread .answer")
        expect(answer).to_contain_text(subject, timeout=60_000)
        expect(answer).to_contain_text(re.compile(r"\bopen\b", re.IGNORECASE))
        call = page.locator("#lens .call").filter(has=page.get_by_text("get_ticket", exact=True))
        expect(call).to_have_count(1)
        expect(call.get_by_text("Allowed", exact=True)).to_be_visible()
        page.get_by_role("button", name="Write a new request", exact=True).click()
        page.get_by_label("Your request").fill("List my tickets")
        page.get_by_role("button", name="Ask the assistant", exact=True).click()
        expect(answer).to_contain_text(subject, timeout=60_000)
        listing = page.locator("#lens .call").filter(has=page.get_by_text("list_my_tickets", exact=True))
        expect(listing.get_by_text("Allowed", exact=True)).to_be_visible()
        expect(page.get_by_role("group", name="Ask the same again in another configuration")).to_have_count(0)
        print("PASS: plain-language ticket listing worked through the protected gateway.")

        assert not page_errors, "Unexpected browser JavaScript error"
        print("PASS: the assistant and the gateway decision agree with the Helpdesk.")
        browser.close()


if __name__ == "__main__":
    main()
