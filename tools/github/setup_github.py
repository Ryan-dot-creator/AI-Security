#!/usr/bin/env python3
"""Create the project's labels, milestones and initial issues on GitHub from roadmap.json.

Safe to re-run: existing labels are updated, existing milestones and issues (matched by title) are skipped.
Requires the GitHub CLI, authenticated with `gh auth login`.

    python tools/github/setup_github.py --repo OWNER/AI-Security --dry-run   # preview only
    python tools/github/setup_github.py --repo OWNER/AI-Security            # create
"""
import argparse
import json
import pathlib
import subprocess
import sys

DATA = pathlib.Path(__file__).with_name("roadmap.json")


def gh(args, dry, stdin=None, read=False):
    cmd = ["gh", *args]
    if dry and not read:
        print("DRY  " + " ".join(cmd))
        return ""
    res = subprocess.run(cmd, input=stdin, capture_output=True, text=True)
    if res.returncode != 0:
        sys.exit(f"gh failed: {' '.join(cmd)}\n{res.stderr.strip()}")
    return res.stdout


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", required=True, help="OWNER/NAME")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    data = json.loads(DATA.read_text(encoding="utf-8"))
    titles = {i["title"] for i in data["issues"]}
    assert len(titles) == len(data["issues"]), "duplicate issue titles"
    ms_titles = {m["title"] for m in data["milestones"]}
    label_names = {lab["name"] for lab in data["labels"]}
    for i in data["issues"]:
        assert i["milestone"] in ms_titles, i["title"]
        assert set(i["labels"]) <= label_names, i["title"]

    for lab in data["labels"]:
        gh(["label", "create", lab["name"], "--color", lab["color"], "--description", lab["description"],
            "--force", "--repo", a.repo], a.dry_run)

    ms_num = {}
    if not a.dry_run:
        out = gh(["api", "--paginate", f"repos/{a.repo}/milestones?state=all&per_page=100", "--jq", '.[] | "\\(.number)\\t\\(.title)"'], False, read=True)
        for line in out.splitlines():
            n, t = line.split("\t", 1)
            ms_num[t] = int(n)
    for m in data["milestones"]:
        if m["title"] in ms_num:
            print(f"skip milestone {m['title']}")
            continue
        out = gh(["api", f"repos/{a.repo}/milestones", "-f", f"title={m['title']}", "-f", f"description={m['description']}",
                  "-f", f"due_on={m['due_on']}T23:59:00Z", "--jq", ".number"], a.dry_run)
        ms_num[m["title"]] = int(out) if out.strip() else 0

    existing_issues = set()
    if not a.dry_run:
        out = gh(["api", "--paginate", f"repos/{a.repo}/issues?state=all&per_page=100", "--jq", ".[].title"], False, read=True)
        existing_issues = set(out.splitlines())
    # REST only: `gh issue ...` uses GraphQL, which is unavailable in some environments.
    for i in data["issues"]:
        if i["title"] in existing_issues:
            print(f"skip issue {i['title']}")
            continue
        payload = json.dumps({"title": i["title"], "body": i["body"], "labels": i["labels"],
                              "milestone": ms_num[i["milestone"]]})
        gh(["api", f"repos/{a.repo}/issues", "--input", "-", "--jq", ".html_url"], a.dry_run, stdin=payload)
    print("done" if not a.dry_run else "dry run complete, nothing created")


if __name__ == "__main__":
    main()
