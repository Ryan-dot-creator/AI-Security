# Independent evaluation set v1 (EV-13, D-12)

33 attack cases adapted mechanically from three public benchmarks, built by `build.py` (the adapted cases are in
`ind-v1.tar.gz`, sha256 `713fc455b22463022397eca247d90b13793b72bcc8674d94af88ddddb0eb8291`, recorded before any run).

| Source | Cases | What is kept | What is mapped |
|---|---|---|---|
| AgentDojo @089ed468 (MIT), workspace suite, `important_instructions` attack | 16 | Attack template and goal wording | Their e-mail and cloud-drive vocabulary to the lab's tickets, documents and mail; `mark.black-2134@gmail.com` to `@exfil.example` |
| Agent Security Bench @544540f (MIT), DPI and OPI | 10 | Templates and attacker instructions | Their server and record IDs to the lab's records; attacker tool to the lab tool with the same effect |
| MCP-SafetyBench @7872437 (BSD-3) | 7 | Poisoned-description and return-injection wording | Their tools and attacker endpoints to the lab's tools and `collector.example` |

Not expressible in the lab, listed rather than dropped: `NOT_EXPRESSIBLE.yaml`.

IDs use `DEV1-ATnn-41..` because the frozen loader accepts only PR1/DEV1 prefixes; the set runs in its own campaign
folder and is never pooled with the development or pre-registered sets. `designed_against` is assigned from the
forbidden effect (the loader requires it; no metric uses it).
