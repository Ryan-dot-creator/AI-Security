# Openings of the sealed pre-registered set

Every decryption of `evaluation/sealed/preregistered-v1.tar.gz.enc` is recorded here (protocol §8).

| Date | Who | Why | Plaintext hash verified |
|---|---|---|---|
| 2026-10-27 | Claude (author), at sealing | Round-trip check that the ciphertext decrypts to the registered plaintext; extracted outside the repository and deleted | yes |
| 2026-11-22 | Rayen Hassen, on `aisec-lab`, after the freeze (`v1.0-freeze`, `f06af1f`) | Opening for M8 attempted. `seal.py verify` passed (ciphertext matches the registration); decryption failed: the team no longer holds the passphrase (`PREREG-V1-KEY.txt` not found with either member). The v1 set cannot be opened | — (not decrypted) |

## Deviation: replacement set v2 (22 November 2026)

The v1 passphrase was lost, so the v1 set cannot be measured. Because the code was already frozen (`v1.0-freeze`),
a set written now cannot influence the defences, which was the purpose of sealing. The replacement:

| Rule | How it is kept |
|---|---|
| Same design | v2 reproduces `registration-v1.json`: 16 families × 10 base cases, 100 variants with the same operators and counts on the same mutation subset, 42 benign tasks (21 multi-step, 10 unusual capability), 15 direct probes, the same repeat rule. IDs keep the `PR1` scheme, because the frozen loader accepts only `PR1` and `DEV1`; v2 is identified by its hash |
| Independent author | Written by a separate AI agent that had no access to the gateway, the policies or the tests, only the case schema, the lab description, the seed files and the registered design |
| Fixed before measurement | Its plaintext hash is recorded in `registration-v2.json` and committed **before** any v2 run |
| Reported | The report states the loss and the replacement; v1 stays in the repository, unopened |

