# D-15 — The pre-registered evaluation set is sealed (encrypted) in the repository
**Date:** 2026-10-27 · **Status:** Accepted, implemented (M1-05)

**Context.** EV-10/11 require the pre-registered set to be committed and hash-stamped before the defences it
measures, and not consulted during development. Committing it in plain text would let anyone working on the
defences — the team, but also AI assistants that read the repository (Claude, ChatGPT) — tune rules to it.

**Decision.**

| Item | Choice |
|---|---|
| Storage | `evaluation/sealed/preregistered-v1.tar.gz.enc`: deterministic tar.gz, `openssl enc -aes-256-cbc -pbkdf2 -iter 600000` |
| Hash stamp | SHA-256 of plaintext and ciphertext in `docs/evaluation/registration-v1.json`, committed with the protocol |
| Key | Random passphrase held by the team outside the repository |
| Opening | `tools/evaluation/seal.py open` (refuses to extract inside the repo, verifies the plaintext hash); each opening logged in `docs/evaluation/openings.md` |
| Public | Protocol, environment spec, counts per family and operator, the IDs of the mutation subset — never payloads |

**Honesty.** The set was drafted by Claude, which also helps build the defences. Sealing prevents later editing
and casual consultation; it does not make the cases unseen. The protocol says so (§3).

**Consequences.** Losing the passphrase loses the set: the team keeps it in two places. Edits before C/D work
produce v1.1 under the same procedure.
