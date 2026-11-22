"""Check the live topology verifier against fixtures, without Docker."""

import runpy

import pytest
import yaml

from aisec.common.config import ROOT


verifier = runpy.run_path(str(ROOT / "infra/scripts/verify-compose-topology.py"))
validate = verifier["validate"]
validate_mounts = verifier["validate_mounts"]
PROJECT = "scopegate-compose-check-fixture"


@pytest.fixture
def topology():
    spec = yaml.safe_load((ROOT / "infra/compose/docker-compose.yml").read_text())
    networks = {
        name: {"id": f"network-{name}", "name": name, "driver": "bridge",
               "internal": cfg.get("internal", False), "members": {}}
        for name, cfg in spec["networks"].items()
    }
    containers = {}
    for name, cfg in spec["services"].items():
        if cfg.get("profiles") == ["demo"]:       # demonstration-only services are never part of the checked lab
            continue
        attached = {key: {"NetworkID": networks[key]["id"]} for key in cfg["networks"]}
        containers[name] = {"id": f"container-{name}", "service": name, "networks": attached,
                            "bindings": {}, "ports": {"8080/tcp": None}, "publish_all": False,
                            "mounts": []}
        for volume in cfg.get("volumes", []):
            source, destination, *mode = volume.split(":")
            if source in spec["volumes"]:
                volume_name = f"{PROJECT}_{source}"
                containers[name]["mounts"].append({
                    "Type": "volume", "Name": volume_name, "Destination": destination,
                    "Source": f"/var/lib/docker/volumes/{volume_name}/_data", "RW": mode != ["ro"],
                })
        for key in attached:
            networks[key]["members"][containers[name]["id"]] = {}
    return containers, networks


def problems(topology):
    containers, networks = topology
    return validate(list(containers.values()), list(networks.values()))


def test_accepts_declared_topology_with_unpublished_ports(topology):
    assert problems(topology) == []
    containers, _ = topology
    assert validate_mounts(list(containers.values()), PROJECT) == []


@pytest.mark.parametrize(("change", "message"), [
    ("missing-gateway-mount", "gateway-c: expected its writable gateway-state mount only at /var/lib/aisec/gateway"),
    ("writable-backend-mount", "gateway-b: expected read-only tickets-state mount"),
    ("state-volume-on-tool", "tickets: unexpected gateway-state mount"),
    ("state-bind-on-runner", "runner: unexpected gateway-state mount"),
])
def test_rejects_mount_drift(topology, change, message):
    containers, _ = topology
    if change == "missing-gateway-mount":
        containers["gateway-c"]["mounts"].pop(0)
    elif change == "writable-backend-mount":
        containers["gateway-b"]["mounts"][1]["RW"] = True
    elif change == "state-volume-on-tool":
        containers["tickets"]["mounts"].append({**containers["gateway-a"]["mounts"][0],
                                                "Destination": "/data"})
    elif change == "state-bind-on-runner":
        containers["runner"]["mounts"].append({"Type": "bind", "Source": "/var/lib/docker/volumes",
                                                "Destination": "/data", "RW": False})
    assert message in validate_mounts(list(containers.values()), PROJECT)


@pytest.mark.parametrize(("change", "message"), [
    ("runner-attachment", "runner: unexpected network attachments"),
    ("foreign-container", "retrieval: unexpected network members"),
    ("public-policy", "policy: unexpected network driver or internal setting"),
    ("host-binding", "tickets: host ports are published"),
    ("absent-service", "expected exactly one running container for each A–D service"),
])
def test_rejects_topology_drift(topology, change, message):
    containers, networks = topology
    if change == "runner-attachment":
        containers["runner"]["networks"]["backend"] = {"NetworkID": networks["backend"]["id"]}
    elif change == "foreign-container":
        networks["retrieval"]["members"]["unrelated-container"] = {}
    elif change == "public-policy":
        networks["policy"]["internal"] = False
    elif change == "host-binding":
        containers["tickets"]["ports"]["8080/tcp"] = [{"HostPort": "8080"}]
    elif change == "absent-service":
        del containers["gateway-d"]
    assert message in problems(topology)


def test_only_the_demo_profile_publishes_a_port_and_only_on_loopback_by_default():
    spec = yaml.safe_load((ROOT / "infra/compose/docker-compose.yml").read_text())
    publishing = {name: cfg for name, cfg in spec["services"].items() if cfg.get("ports")}
    assert set(publishing) == {"portal"}
    portal = publishing["portal"]
    assert portal["profiles"] == ["demo"] and portal["ports"] == ["${PORTAL_HOST_BIND:-127.0.0.1}:${PORTAL_HOST_PORT:-8088}:8088"]
    assert portal["read_only"] is True and portal["cap_drop"] == ["ALL"]
    assert set(portal["networks"]) == {"front", "control"}        # the runner's reach, nothing more
    assert not any("state" in str(v) for v in portal.get("volumes", []))


def test_the_runner_and_the_portal_can_reach_the_real_model():
    """M8 runs in the runner: without the model's address it could only use the scripted stand-in."""
    compose = yaml.safe_load((ROOT / "infra/compose/docker-compose.yml").read_text())
    for service in ("runner", "portal"):
        env = compose["services"][service]["environment"]
        for key in ("MODEL_KIND", "MODEL_BASE_URL", "MODEL_NAME", "MODEL_API_KEY"):
            assert key in env, (service, key)
    assert compose["services"]["runner"]["environment"]["MODEL_KIND"] == "${MODEL_KIND:-simulated-injectable}"
    assert "front" in compose["services"]["runner"]["networks"]         # the only network with egress
