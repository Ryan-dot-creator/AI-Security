"""The lab image must carry every repository file the code reads at run time.

Found by preparing the DEV1 campaign for Compose: `docs/` is excluded from the build context, yet the runner's
loader, planting and oracles read the public registered contract from it, so the runner could not even be
imported inside a container. The Compose check now runs DEV1 in the image; this test names the cause early.
"""

import re

from aisec.common.config import ROOT

SOURCES = sorted((ROOT / "src").rglob("*.py"))
DOC_PATH = re.compile(r"docs/evaluation/[A-Za-z0-9._-]+\.(?:yaml|json)")


def test_every_docs_file_read_by_the_code_is_shipped_in_the_image():
    read = {m for path in SOURCES for m in DOC_PATH.findall(path.read_text())}
    assert read == {"docs/evaluation/lab-environment-v1.yaml", "docs/evaluation/registration-v1.json"}
    ignore = (ROOT / ".dockerignore").read_text().splitlines()
    dockerfile = (ROOT / "infra/compose/Dockerfile").read_text()
    for path in read:
        assert f"!{path}" in ignore, f"{path} is still excluded from the build context"
        assert path in dockerfile, f"{path} is not copied into the image"
        assert (ROOT / path).is_file()


def test_nothing_else_under_docs_enters_the_image():
    ignore = (ROOT / ".dockerignore").read_text().splitlines()
    assert "docs" in ignore
    assert [line for line in ignore if line.startswith("!")] == [
        "!docs/evaluation/lab-environment-v1.yaml", "!docs/evaluation/registration-v1.json"]
    copies = [line for line in (ROOT / "infra/compose/Dockerfile").read_text().splitlines() if "docs/" in line
              and line.startswith("COPY")]
    assert len(copies) == 1 and "prereg" not in copies[0] and ".enc" not in copies[0]
