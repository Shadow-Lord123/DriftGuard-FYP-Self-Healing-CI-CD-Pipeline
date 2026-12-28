#!/usr/bin/env python3
"""generate_patch.py - turn drift findings into a deterministic patch of terraform.tfvars.json.

"Keep the change" = make the code describe reality.  Only drift that can be expressed
through a root variable is patchable; everything else is reported as unpatchable so a
human decides (the only safe option there is to revert).

Usage: python remediation/generate_patch.py findings.json terraform.tfvars.json \
           [--write] [-o patch_report.json]
Exit : 0 = nothing to patch, 2 = patch produced, 3 = some drift is not patchable.
"""
import argparse
import json
import re
import sys

SG_TYPE = "aws_security_group"


def rule_key(rule):
    cidr = re.sub(r"[^0-9a-zA-Z]+", "_", rule["cidr_ipv4"]).strip("_")
    return f"drift_{rule['protocol']}_{rule['port']}_{cidr}"


def to_tfvars_rule(actual):
    """Convert one real security-group rule to our ingress_rules shape, or None."""
    if actual.get("ipv6_cidr_blocks") or actual.get("prefix_list_ids") \
            or actual.get("security_groups") or actual.get("self"):
        return None
    cidrs = actual.get("cidr_blocks") or []
    if len(cidrs) != 1 or actual.get("from_port") != actual.get("to_port"):
        return None
    return {
        "cidr_ipv4": cidrs[0],
        "description": actual.get("description") or "Adopted from drift",
        "port": actual["from_port"],
        "protocol": actual["protocol"],
    }


def same_rule(a, b):
    return all(a.get(k) == b.get(k) for k in ("cidr_ipv4", "port", "protocol"))


def set_var(tfvars, actions, var, value, summary):
    """Record a 'set variable' action unless the code already has that value."""
    if tfvars.get(var) == value:
        return
    if any(a["path"] == var and a["value"] == value for a in actions):
        return
    actions.append({"op": "set", "path": var, "value": value, "summary": summary})
    tfvars[var] = value


def handle_security_group(f, rules, actions, unpatchable):
    for ch in f["observed_changes"]:
        path = ch["path"]
        if path == "ingress[+]":
            rule = to_tfvars_rule(ch["actual_value"])
            if rule is None:
                unpatchable.append({"address": f["address"], "reason": f"rule not expressible in ingress_rules: {ch['actual_value']}"})
                continue
            if any(same_rule(rule, r) for r in rules.values()):
                continue
            key = rule_key(rule)
            rules[key] = rule
            actions.append({"op": "add", "path": f"ingress_rules.{key}", "value": rule,
                            "summary": f"allow {rule['protocol']} {rule['port']} from {rule['cidr_ipv4']}"})
        elif path == "ingress[-]":
            gone = to_tfvars_rule(ch["state_value"])
            for key, r in sorted(rules.items()):
                if gone and same_rule(gone, r):
                    del rules[key]
                    actions.append({"op": "remove", "path": f"ingress_rules.{key}", "value": r,
                                    "summary": f"remove {r['protocol']} {r['port']} from {r['cidr_ipv4']}"})
                    break
        else:
            unpatchable.append({"address": f["address"], "reason": f"change at {path} has no variable"})


def handle_s3_versioning(f, tfvars, actions, unpatchable):
    for ch in f["observed_changes"]:
        path, val = ch["path"], ch["actual_value"]
        if path == "versioning_configuration[+]" and isinstance(val, dict) and "status" in val:
            on = val["status"] == "Enabled"
            set_var(tfvars, actions, "bucket_versioning_enabled", on, f"S3 versioning {'enabled' if on else 'suspended'}")
        elif path == "versioning_configuration[-]":
            continue  # the old value; the [+] entry carries the new one
        else:
            unpatchable.append({"address": f["address"], "reason": f"change at {path} has no variable"})


def handle_s3_bucket(f, tfvars, actions, unpatchable):
    # the legacy inline "versioning" block on aws_s3_bucket mirrors aws_s3_bucket_versioning
    for ch in f["observed_changes"]:
        path, val = ch["path"], ch["actual_value"]
        if path == "versioning[+]" and isinstance(val, dict) and "enabled" in val:
            set_var(tfvars, actions, "bucket_versioning_enabled", bool(val["enabled"]),
                    f"S3 versioning {'enabled' if val['enabled'] else 'suspended'}")
        elif path == "versioning[-]":
            continue
        else:
            unpatchable.append({"address": f["address"], "reason": f"change at {path} has no variable"})


PAB_FIELDS = ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")


def handle_public_access_block(f, tfvars, actions, unpatchable):
    changed = {c["path"]: c["actual_value"] for c in f["observed_changes"]}
    if set(changed) == set(PAB_FIELDS) and all(v is False for v in changed.values()):
        set_var(tfvars, actions, "bucket_block_public_access", False, "S3 public access block turned off")
    elif set(changed) <= set(PAB_FIELDS) and changed:
        unpatchable.append({"address": f["address"],
                            "reason": f"only part of the public access block changed ({sorted(changed)}); one variable controls all four settings"})
    else:
        unpatchable.append({"address": f["address"], "reason": f"change not expressible as a variable: {sorted(changed) or 'resource removed'}"})


def handle_instance(f, tfvars, actions, unpatchable):
    old_root = new_root = None
    for ch in f["observed_changes"]:
        path = ch["path"]
        if path == "instance_type":
            set_var(tfvars, actions, "instance_type", ch["actual_value"], f"instance type changed to {ch['actual_value']}")
        elif path == "root_block_device[+]":
            new_root = ch["actual_value"]
        elif path == "root_block_device[-]":
            old_root = ch["state_value"]
        else:
            unpatchable.append({"address": f["address"], "reason": f"change at {path} has no variable"})
    if new_root is not None:
        differing = {k for k in set(new_root) | set(old_root or {}) if (old_root or {}).get(k) != new_root.get(k)}
        if differing == {"volume_size"}:
            set_var(tfvars, actions, "root_volume_size_gb", new_root["volume_size"],
                    f"root volume resized to {new_root['volume_size']} GB")
        else:
            unpatchable.append({"address": f["address"], "reason": f"root volume change not expressible as a variable: {sorted(differing)}"})


HEAD_TYPES = {
    "security_group": {SG_TYPE},
    "s3_bucket": {"aws_s3_bucket", "aws_s3_bucket_versioning", "aws_s3_bucket_public_access_block"},
    "ec2_instance": {"aws_instance"},
}


def build_patch(findings, tfvars, head=None):
    new = dict(tfvars)
    rules = dict(tfvars.get("ingress_rules", {}))
    actions, unpatchable = [], []
    for f in findings["findings"]:
        if f.get("classification", "drift") != "drift":
            continue  # pending code change or refresh noise: nothing to adopt
        f = dict(f, observed_changes=f.get("relevant_changes", f["observed_changes"]))
        t = f["resource_type"]
        if not f["observed_changes"]:
            continue
        if head and t not in HEAD_TYPES[head]:
            unpatchable.append({"address": f["address"], "reason": "no variable maps to this resource type"})
        elif t == SG_TYPE:
            handle_security_group(f, rules, actions, unpatchable)
        elif t == "aws_s3_bucket_versioning":
            handle_s3_versioning(f, new, actions, unpatchable)
        elif t == "aws_s3_bucket":
            handle_s3_bucket(f, new, actions, unpatchable)
        elif t == "aws_s3_bucket_public_access_block":
            handle_public_access_block(f, new, actions, unpatchable)
        elif t == "aws_instance":
            handle_instance(f, new, actions, unpatchable)
        else:
            unpatchable.append({"address": f["address"], "reason": "no variable maps to this resource type"})
    if "ingress_rules" in tfvars or rules:
        new["ingress_rules"] = dict(sorted(rules.items()))
    return new, actions, unpatchable


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("findings")
    ap.add_argument("tfvars")
    ap.add_argument("--write", action="store_true", help="rewrite the tfvars file")
    ap.add_argument("-o", "--output")
    ap.add_argument("--head", choices=sorted(HEAD_TYPES), help="only patch this head's resource types")
    args = ap.parse_args()
    with open(args.findings, encoding="utf-8") as fh:
        findings = json.load(fh)
    with open(args.tfvars, encoding="utf-8") as fh:
        tfvars = json.load(fh)
    new, actions, unpatchable = build_patch(findings, tfvars, args.head)
    report = {"patch_actions": actions, "unpatchable": unpatchable}
    if args.write and actions:
        with open(args.tfvars, "w", encoding="utf-8") as fh:
            json.dump(new, fh, indent=2)
            fh.write("\n")
    text = json.dumps(report, indent=2)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    print(text)
    if unpatchable:
        return 3
    return 2 if actions else 0


if __name__ == "__main__":
    sys.exit(main())