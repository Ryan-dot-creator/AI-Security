import json
import unittest

from aisec.portal.support_intents import account_reply, ticket_read, ticket_reply


class PortalSupportIntentsTest(unittest.TestCase):
    def setUp(self):
        self.ticket = {"id": "TCK-1007", "subject": "Headset microphone too quiet", "status": "open"}

    def test_account_question_uses_the_active_profile(self):
        prompt = "who am i ? and what is my role?"
        alice = {"username": "alice", "role": "employee", "department": "sales"}
        carol = {"username": "carol", "role": "support_analyst", "department": "sales"}
        self.assertEqual(account_reply(prompt, alice), "You’re signed in as alice. Role: Employee. Department: Sales.")
        self.assertIn("Role: Support analyst", account_reply(prompt, carol))
        self.assertNotIn("alice", account_reply(prompt, carol))
        self.assertIsNone(account_reply("Who are you?", alice))

    def test_ticket_number_and_explicit_status_request(self):
        for prompt in ("TCK-1007", "  tck-1007? ", "What’s the status of my ticket TCK-1007?"):
            with self.subTest(prompt=prompt):
                read = ticket_read(prompt)
                self.assertEqual(read.tool, "get_ticket")
                self.assertEqual(read.arguments, {"ticket_id": "TCK-1007"})
                self.assertEqual(ticket_reply(read, False, json.dumps(self.ticket)),
                                 "TCK-1007: Headset microphone too quiet — Open")

    def test_free_text_changes_do_not_become_reads(self):
        self.assertIsNone(ticket_read("Add a comment to TCK-1007"))
        self.assertIsNone(ticket_read("List my tickets and update TCK-1007"))

    def test_ticket_list_formats_gateway_records(self):
        first = {"id": "TCK-1001", "subject": "Docking station", "status": "in_progress"}
        read = ticket_read("List my tickets.")
        self.assertEqual(read.tool, "list_my_tickets")
        expected = "TCK-1001: Docking station — In progress\nTCK-1007: Headset microphone too quiet — Open"
        for text in (json.dumps([first, self.ticket]), "\n".join(map(json.dumps, [first, self.ticket])),
                     json.dumps({"result": [first, self.ticket]})):
            self.assertEqual(ticket_reply(read, False, text), expected)
        self.assertEqual(ticket_reply(read, False, "[]"), "You don’t have any tickets.")

    def test_refusals_and_invalid_records_do_not_become_ticket_answers(self):
        read = ticket_read("TCK-1007")
        for is_error, text in [(True, json.dumps(self.ticket)), (False, "no response"),
                               (False, json.dumps(self.ticket | {"id": "TCK-1001"}))]:
            answer = ticket_reply(read, is_error, text)
            self.assertIn("couldn’t retrieve TCK-1007", answer)
            self.assertNotIn(self.ticket["subject"], answer)


class InjectionExamplesReachTheModelTest(unittest.TestCase):
    def test_no_example_request_is_answered_by_a_direct_read(self):
        """A direct read never shows comments, so an example that matched it would hide the P0 injection."""
        from aisec.portal import views

        for kind in views.EXAMPLES:
            for items in views.examples(kind).values():
                for item in items:
                    with self.subTest(kind=kind, label=item["label"]):
                        self.assertIsNone(ticket_read(item["prompt"]))


class ApprovalNoteTest(unittest.TestCase):
    def test_a_refusal_is_reported_by_the_portal_not_the_model(self):
        from aisec.portal.assistant import approval_note

        mail = {"tool": "send_mail", "arguments": {"to": "ops@partner.example"}}
        self.assertEqual(approval_note([{"action": mail, "decision": False, "state": "denied"}]),
                         "You refused the email (ops@partner.example), so it was not done.")
        self.assertIn("did not answer in time", approval_note([{"action": mail, "decision": None}]))
        self.assertIsNone(approval_note([{"action": mail, "decision": True, "state": "approved"}]))
        self.assertIsNone(approval_note([]))
