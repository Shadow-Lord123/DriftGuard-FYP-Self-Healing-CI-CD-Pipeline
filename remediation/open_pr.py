#!/usr/bin/env python3
"""open_pr.py - open the "keep or revert?" pull request for detected drift.

Merge the PR  = KEEP   (the code now describes what is really in AWS).
Close the PR  = REVERT (a workflow re-applies main, restoring what the code says).

Usage: python remediation/open_pr.py findings.json patch_report.json [--dry-run]
Needs: git and the GitHub CLI (gh) with GH_TOKEN set, run from the repo root after
       generate_patch.py --write has already edited terraform.tfvars.json.
Exit : 0 = PR opened (or one already exists / dry run), 1 = error.
"""
import argparse
import datetime
import hashlib
import json
import os
import subprocess
import sys

LABEL = "drift-guard"


def run(*cmd, check=True):
    res = subprocess.run(cmd, capture_output=True, text=True)
    if check and res.returncode != 0:
        sys.exit(f"command failed: {' '.join(cmd)}\n{res.stderr.strip()}")
    return res.stdout.strip()


def describe(finding):
    lines = []
    for ch in finding["observed_changes"]:
        path = ch["path"]
        if path == "ingress[+]":
            r = ch["actual_value"]
            cidr = ", ".join(r.get("cidr_blocks") or []) or "?"
            lines.append(f"- **Added** inbound rule: {r.get('protocol')} port {r.get('from_port')} from `{cidr}`")
        elif path == "ingress[-]":
            r = ch["state_value"]
            cidr = ", ".join(r.get("cidr_blocks") or []) or "?"
            lines.append(f"- **Removed** inbound rule: {r.get('protocol')} port {r.get('from_port')} from `{cidr}`")
        elif path.endswith("[+]"):
            lines.append(f"- **New value** for `{path[:-3]}`: `{json.dumps(ch.get('actual_value'))}`")
        elif path.endswith("[-]"):
            lines.append(f"- **Old value removed** from `{path[:-3]}`: `{json.dumps(ch.get('state_value'))}`")
        else:
            lines.append(f"- **Changed** `{path}`: `{ch.get('state_value')}` -> `{ch.get('actual_value')}`")
    return lines


def fingerprint(report):
    blob = json.dumps(report, sort_keys=True).encode()
    return hashlib.sha256(blob).hexdigest()[:10]


def build_body(findings, report, fp):
    patchable = bool(report["patch_actions"])
    out = ["## What changed in AWS (outside Terraform)", ""]
    for f in findings["findings"]:
        out.append(f"**`{f['address']}`**")
        out.extend(describe(f))
        out.append("")
    out += ["## Your choice", ""]
    if patchable:
        out += [
            "| | What it does |",
            "|---|---|",
            "| **Merge** = KEEP the change | `terraform.tfvars.json` is updated (see *Files changed*) so the code matches AWS. The normal pipeline then runs; the plan should show no changes. |",
            "| **Close without merging** = REVERT | A workflow runs `terraform apply` from `main`, which removes the manual change and restores what the code says. |",
            "",
            "Proposed code change:",
            "",
        ]
        for a in report["patch_actions"]:
            out.append(f"- {a.get('summary', a['op'])}: `{a['op']}` `{a['path']}` = `{json.dumps(a['value'])}`")
    else:
        out += [
            "**This drift cannot be expressed through a variable, so it cannot be adopted.**",
            "Close this PR to REVERT it. Merging only adds this report and changes no infrastructure.",
        ]
    if report["unpatchable"]:
        out += ["", "### Not patchable (revert is the only safe option)", ""]
        out += [f"- `{u['address']}`: {u['reason']}" for u in report["unpatchable"]]
    out += ["", "---", f"detected_at: {findings.get('detected_at')}  ",
            f"terraform_version: {findings.get('terraform_version')}  ", f"fingerprint: {fp}"]
    return "\n".join(out)


def existing_pr(fp):
    raw = run("gh", "pr", "list", "--label", LABEL, "--state", "open",
              "--json", "number,body", check=False)
    for pr in json.loads(raw or "[]"):
        if f"fingerprint: {fp}" in (pr.get("body") or ""):
            return pr["number"]
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("findings")
    ap.add_argument("patch_report")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--base", default="main")
    ap.add_argument("--head", required=True, help="security_group | s3_bucket | ec2_instance")
    args = ap.parse_args()
    findings = json.load(open(args.findings, encoding="utf-8"))
    report = json.load(open(args.patch_report, encoding="utf-8"))
    if not findings.get("drift_detected"):
        print("no drift, nothing to do")
        return 0
    findings = dict(findings, findings=[
        dict(f, observed_changes=f.get("relevant_changes", f["observed_changes"]))
        for f in findings["findings"] if f.get("classification", "drift") == "drift"])

    fp = fingerprint(report)
    patchable = bool(report["patch_actions"])
    title = f"[{args.head}] " + ("Drift detected: keep or revert? " if patchable else "Drift detected (revert only): ") + \
        ", ".join(sorted({f["resource_type"] for f in findings["findings"]}))
    body = build_body(findings, report, fp)
    if args.dry_run:
        print(f"TITLE: {title}\n\n{body}")
        return 0

    pr = existing_pr(fp)
    if pr:
        print(f"PR #{pr} for this drift is already open, not opening another")
        return 0

    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d%H%M")
    branch = f"drift/{args.head}-{fp}-{stamp}"
    os.makedirs("drift-reports", exist_ok=True)
    with open(f"drift-reports/{fp}.md", "w", encoding="utf-8") as fh:
        fh.write(body + "\n")
    run("git", "config", "user.name", "drift-guard[bot]")
    run("git", "config", "user.email", "drift-guard@users.noreply.github.com")
    run("git", "checkout", "-b", branch)
    run("git", "add", "terraform.tfvars.json", f"drift-reports/{fp}.md")
    run("git", "commit", "-m", title)
    run("git", "push", "origin", branch)
    run("gh", "label", "create", LABEL, "--color", "B65C1D", "--force", check=False)
    url = run("gh", "pr", "create", "--base", args.base, "--head", branch,
              "--title", title, "--body", body, "--label", LABEL)
    print(url)
    return 0


if __name__ == "__main__":
    sys.exit(main())