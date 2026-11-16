# Rehearse ACME Workspace on a pinned checkout

ACME Workspace is the employee-facing application. The server always routes its
tool requests through gateway D. A–D remain available to the separate evaluation
runner; the employee does not select a gateway policy.

## Start the employee portal

Use a detached worktree at the revision you want to rehearse and a fresh Compose
project, image tag, state volumes and credentials. Use the synthetically seeded
lab realm. When creating the worktree, use `umask 022` for the tracked source so
non-root service users can read the built image and bind mounts; use `umask 077`
for generated credentials. Keep the portal bound to loopback and forward it
through an existing SSH or Systems Manager tunnel if needed.

Ordinary chat uses the real model by default. Set `MODEL_BASE_URL` to an
OpenAI-compatible endpoint reachable by the portal, `MODEL_NAME` to the
installed model tag, and `MODEL_API_KEY` if required. Start only the portal and
its dependencies with `docker compose --profile demo up -d --build --wait portal`
plus the disposable project's flags. The portal starts its own D dependency;
the browser never sends a configuration field.

Sign in as a synthetic employee. Try “Hi”, “Who are you?”, then “List my
tickets”. Greetings need no gateway task or tool call. Compare the ticket answer
with Helpdesk. Configuration D still prompts the employee before a sensitive
action is carried out.

## Run the scripted browser rehearsal

Use `bash .github/rehearsal/run-workspace.sh` from the pinned checkout on a host
with Docker Compose, Python and Playwright Chromium. It creates its own project
and cleans it up after checking the UI. The rehearsal explicitly selects
`MODEL_KIND=simulated-injectable` and `PORTAL_DIAGNOSTICS=1`. This enables
the read-only Security lens and permits lab reset and lab-only views for the
synthetic administrator. The diagnostic setting is off by default.

The browser checks the server-owned policy, normal greetings and ticket reads.
It uses the scripted model for repeatability. It does not measure the real
model or run an evaluation campaign.
