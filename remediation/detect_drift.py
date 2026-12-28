#!/usr/bin/env python3
"""detect_drift.py - read `terraform show -json` output and report drift.

Usage:  python remediation/detect_drift.py plan.json [-o findings.json]
Exit:   0 = no drift, 2 = drift found, 1 = error (matches `terraform plan -detailed-exitcode`).

Terraform's plan JSON has two relevant sections:
  resource_drift   - what changed OUTSIDE Terraform (state value -> real value)
  resource_changes - what Terraform would now do to bring reality back to the code
                     (before = real value, after = value from configuration)
"""
import argparse
import json
import re
import sys
from datetime import datetime, timezone

IGNORED_ACTIONS = {("no-op",), ("read",)}


HEADS = ("security_group", "s3_bucket", "ec2_instance")


def head_of(address):
    """module.s3_bucket.aws_s3_bucket.this -> s3_bucket (or 'other')."""
    m = re.match(r"module\.([a-z0-9_]+)\.", address)
    return m.group(1) if m and m.group(1) in HEADS else "other"


def diff(before, after, path=""):
    """Return [(path, before, after)] for every leaf that differs."""
    if before == after:
        return []
    if isinstance(before, dict) and isinstance(after, dict):
        out = []
        for key in sorted(set(before) | set(after)):
            out += diff(before.get(key), after.get(key), f"{path}.{key}" if path else key)
        return out
    if isinstance(before, list) and isinstance(after, list):
        # Lists of rules: report added/removed elements, not index shifts.
        removed = [x for x in before if x not in after]
        added = [x for x in after if x not in before]
        out = [(f"{path}[-]", x, None) for x in removed]
        out += [(f"{path}[+]", None, x) for x in added]
        return out
    return [(path, before, after)]


def resource_changes(entries):
    result = {}
    for e in entries or []:
        ch = e.get("change", {})
        actions = tuple(ch.get("actions", []))
        if actions in IGNORED_ACTIONS:
            continue
        result[e["address"]] = {
            "type": e.get("type"),
            "actions": list(actions),
            "diffs": diff(ch.get("before"), ch.get("after")),
            "after_unknown": ch.get("after_unknown", {}),
        }
    return result


def analyse(plan, module=None):
    drift = {}
    for e in plan.get("resource_drift", []) or []:
        ch = e.get("change", {})
        drift[e["address"]] = {
            "type": e.get("type"),
            "actions": ch.get("actions", []),
            "diffs": diff(ch.get("before"), ch.get("after")),
        }
    fixes = resource_changes(plan.get("resource_changes"))

    findings = []
    for address in sorted(set(drift) | set(fixes)):
        if module and not address.startswith(module + "."):
            continue  # another head's resource
        d = drift.get(address)
        f = fixes.get(address)
        findings.append({
            "address": address,
            "head": head_of(address),
            "actionable": bool(f and f["diffs"]),
            "resource_type": (d or f)["type"],
            "drifted_outside_terraform": d is not None,
            "terraform_actions": f["actions"] if f else [],
            "observed_changes": [
                {"path": p, "state_value": b, "actual_value": a}
                for p, b, a in (d["diffs"] if d else [])
            ],
            "required_changes": [
                {"path": p, "actual_value": b, "desired_value": a}
                for p, b, a in (f["diffs"] if f else [])
            ],
        })
    by_head = {h: {"findings": 0, "outside_terraform": 0, "actionable": 0} for h in HEADS + ("other",)}
    for x in findings:
        b = by_head[x["head"]]
        b["findings"] += 1
        b["outside_terraform"] += x["drifted_outside_terraform"]
        b["actionable"] += x["actionable"]
    return {
        "by_head": by_head,
        "detected_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "terraform_version": plan.get("terraform_version"),
        "drift_detected": bool(findings),
        "resource_count": len(findings),
        "findings": findings,
    }


def markdown(report):
    out = ["| Resource | Changed outside Terraform | Terraform would fix |", "|---|---|---|"]
    for h, b in report["by_head"].items():
        if h == "other" and not b["findings"]:
            continue
        out.append(f"| {h} | {b['outside_terraform']} | {b['actionable']} |")
    out.append("")
    for x in report["findings"]:
        tag = "DRIFT" if x["drifted_outside_terraform"] else "pending code change"
        out.append(f"**{x['head']}** `{x['address']}` ({tag})")
        for c in x["observed_changes"]:
            out.append(f"- `{c['path']}`: `{json.dumps(c['state_value'])}` -> `{json.dumps(c['actual_value'])}`")
        out.append("")
    if not report["findings"]:
        out.append("No drift detected.")
    return "\n".join(out) + f"\n\ndetected_at: {report['detected_at']}\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("plan_json")
    ap.add_argument("-o", "--output")
    ap.add_argument("--markdown", help="also write a readable summary to this file")
    ap.add_argument("--module", help="only report resources under this module, e.g. module.s3_bucket")
    args = ap.parse_args()
    try:
        with open(args.plan_json, encoding="utf-8") as fh:
            plan = json.load(fh)
        report = analyse(plan, args.module)
    except (OSError, json.JSONDecodeError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.markdown:
        with open(args.markdown, "w", encoding="utf-8") as fh:
            fh.write(markdown(report))
    text = json.dumps(report, indent=2, default=str)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    print(text)
    return 2 if report["drift_detected"] else 0


if __name__ == "__main__":
    sys.exit(main())
