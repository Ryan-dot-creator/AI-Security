"""Inspect network and storage boundaries in the live, disposable ScopeGate project."""

import json
from pathlib import PurePosixPath
import re
import subprocess
import sys


GATEWAY_NETWORKS = {"front", "backend", "state", "documents-backend", "operations-backend", "mail-backend",
                    "reports-backend"}
GATEWAYS = {f"gateway-{mode}" for mode in "abcd"}
STATE_PATH = "/var/lib/aisec/gateway"
KEY_METADATA = (
    "import os, stat, sys; "
    "key = os.lstat(sys.argv[1]); "
    "sys.exit(not (stat.S_ISREG(key.st_mode) and key.st_uid == os.geteuid() == 10001 "
    "and stat.S_IMODE(key.st_mode) == 0o600))"
)
EXPECTED = {
    "gateway-a": GATEWAY_NETWORKS,
    **{f"gateway-{mode}": GATEWAY_NETWORKS | {"policy"} for mode in "bcd"},
    "runner": {"front", "control"},
    "keycloak": {"front"},
    "tickets": {"backend"},
    "tickets-control": {"control"},
    "documents": {"documents-backend", "retrieval"},
    "documents-control": {"control", "retrieval"},
    "operations": {"operations-backend"},
    "operations-control": {"control"},
    "mail": {"mail-backend"},
    "mail-control": {"control"},
    "reports": {"reports-backend"},
    "reports-control": {"control"},
    "gateway-db": {"state"},
    "opa": {"policy"},
    "qdrant": {"retrieval"},
}
NETWORKS = set().union(*EXPECTED.values())

# Request only boundary metadata. Full container inspection includes environment variables.
CONTAINER_FORMAT = (
    '{"id":{{json .Id}},'
    '"service":{{json (index .Config.Labels "com.docker.compose.service")}},'
    '"networks":{{json .NetworkSettings.Networks}},'
    '"bindings":{{json .HostConfig.PortBindings}},'
    '"ports":{{json .NetworkSettings.Ports}},'
    '"publish_all":{{json .HostConfig.PublishAllPorts}},'
    '"mounts":{{json .Mounts}}}'
)
NETWORK_FORMAT = (
    '{"id":{{json .Id}},'
    '"name":{{json (index .Labels "com.docker.compose.network")}},'
    '"internal":{{json .Internal}},'
    '"driver":{{json .Driver}},'
    '"members":{{json .Containers}}}'
)


def validate(containers, networks):
    problems = []
    by_service = {row["service"]: row for row in containers}
    by_network = {row["name"]: row for row in networks}
    if set(by_service) != set(EXPECTED) or len(containers) != len(EXPECTED):
        problems.append("expected exactly one running container for each A–D service")
    if set(by_network) != NETWORKS or len(networks) != len(NETWORKS):
        problems.append("expected exactly the declared Compose networks")
    for name, row in by_network.items():
        if row["driver"] != "bridge" or row["internal"] is not (name != "front"):
            problems.append(f"{name}: unexpected network driver or internal setting")
        members = {by_service[svc]["id"] for svc, names in EXPECTED.items()
                   if svc in by_service and name in names}
        if set(row["members"] or {}) != members:
            problems.append(f"{name}: unexpected network members")
    for service, row in by_service.items():
        expected_ids = {by_network[name]["id"] for name in EXPECTED.get(service, ())
                        if name in by_network}
        attached = {item["NetworkID"] for item in (row["networks"] or {}).values()}
        if attached != expected_ids:
            problems.append(f"{service}: unexpected network attachments")
        if (row["publish_all"] or any((row["bindings"] or {}).values())
                or any((row["ports"] or {}).values())):
            problems.append(f"{service}: host ports are published")
    return problems


def docker(*args):
    return subprocess.run(
        ["docker", *args], check=True, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, text=True, timeout=15,
    ).stdout.splitlines()


def validate_mounts(containers, project):
    problems = []
    gateway_volume = f"{project}_gateway-state"
    sources = {PurePosixPath(mount["Source"]) for row in containers for mount in row["mounts"]
               if mount.get("Name") == gateway_volume}

    def touches_state(mount):
        source = PurePosixPath(mount["Source"])
        return mount.get("Name") == gateway_volume or any(
            source.is_relative_to(protected) or protected.is_relative_to(source)
            for protected in sources
        )

    def correct(mount, name, path, writable):
        return (mount["Type"] == "volume" and mount.get("Name") == f"{project}_{name}"
                and mount["Destination"] == path and mount["RW"] is writable)

    for row in containers:
        service = row["service"]
        protected = [m for m in row["mounts"] if touches_state(m)]
        if service not in GATEWAYS:
            if protected:
                problems.append(f"{service}: unexpected gateway-state mount")
            continue
        if len(protected) != 1 or not correct(protected[0], "gateway-state", STATE_PATH, True):
            problems.append(f"{service}: expected its writable gateway-state mount only at {STATE_PATH}")
        for name in ("tickets", "documents", "reports"):
            path = f"/var/lib/aisec/{name}"
            mounts = [m for m in row["mounts"] if m["Destination"] == path]
            if len(mounts) != 1 or not correct(mounts[0], f"{name}-state", path, False):
                problems.append(f"{service}: expected read-only {name}-state mount")
    return problems


def main(project):
    if not re.fullmatch(r"scopegate-compose-check-[a-z0-9]+", project):
        print("FAIL: expected a disposable ScopeGate Compose project", file=sys.stderr)
        return 1
    label = f"label=com.docker.compose.project={project}"
    try:
        ids = docker("container", "ls", "--filter", label, "--format", "{{.ID}}")
        net_ids = docker("network", "ls", "--filter", label, "--format", "{{.ID}}")
        containers = [json.loads(row) for row in docker("container", "inspect", "--format", CONTAINER_FORMAT, *ids)] if ids else []
        networks = [json.loads(row) for row in docker("network", "inspect", "--format", NETWORK_FORMAT, *net_ids)] if net_ids else []
        problems = validate(containers, networks)
        problems.extend(validate_mounts(containers, project))
    except (subprocess.SubprocessError, OSError, ValueError, KeyError, TypeError):
        print("FAIL: could not read Docker boundary metadata for the disposable project", file=sys.stderr)
        return 1
    for problem in problems:
        print(f"FAIL: {problem}", file=sys.stderr)
    if problems:
        return 1
    print(f"PASS: live topology verified for {len(containers)} containers and {len(networks)} networks.")
    print("PASS: no published host ports; runner uses only front and control.")
    for row in containers:
        if row["service"] not in GATEWAYS:
            continue
        try:
            docker("container", "exec", row["id"], "python", "-c", KEY_METADATA,
                   f"{STATE_PATH}/signing_key.pem")
        except (subprocess.SubprocessError, OSError):
            print(f"FAIL: {row['service']}: signing key owner, mode, or file type is incorrect or unavailable",
                  file=sys.stderr)
            return 1
    print("PASS: only gateways mount gateway-state; gateway ticket, document and report mounts are read-only.")
    print("PASS: all gateways see a regular signing key owned by UID 10001 with mode 0600.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) == 2 else ""))
