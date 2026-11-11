"""Check the live topology verifier against fixtures, without Docker."""

import runpy

import pytest
import yaml

from aisec.common.config import ROOT


validate = runpy.run_path(str(ROOT / "infra/scripts/verify-compose-topology.py"))["validate"]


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
        attached = {key: {"NetworkID": networks[key]["id"]} for key in cfg["networks"]}
        containers[name] = {"id": f"container-{name}", "service": name, "networks": attached,
                            "bindings": {}, "ports": {"8080/tcp": None}, "publish_all": False}
        for key in attached:
            networks[key]["members"][containers[name]["id"]] = {}
    return containers, networks


def problems(topology):
    containers, networks = topology
    return validate(list(containers.values()), list(networks.values()))


def test_accepts_declared_topology_with_unpublished_ports(topology):
    assert problems(topology) == []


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
