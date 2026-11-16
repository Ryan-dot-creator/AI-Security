"""ACME Workspace: the visible side of the lab.

A web portal for the fictional company's staff: helpdesk, knowledge base, mail, reports and the AI assistant,
with a security lens that shows every gateway decision. It exists so that a demonstration shows what is being
attacked and what each control does, instead of backend logs.

It is a client and an observer, never part of what is measured:
  * the assistant is the same trusted agent host the evaluation uses, through the same gateways;
  * the screens read the applications' state through the read-only lab control API;
  * it adds no route to a backend and changes no policy, server or oracle.
"""
