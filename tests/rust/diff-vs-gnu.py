#!/usr/bin/env python3
"""Compare the Rust dry-run diff (crates/ca-core/src/diff.rs) with GNU diff -u.

Random registries are changed the way ca commands change them; both diffs of the
jq -S output must be identical. A single change (what almost every command makes)
must always match; changes in several places at once may pair equal lines
differently in rare cases (both diffs are minimal), so a small share is allowed.

    python3 -I tests/rust/diff-vs-gnu.py target/debug/examples/udiff
"""
import json
import os
import random
import subprocess
import sys
import tempfile

UDIFF = sys.argv[1]


def node(i):
    return {"name": f"n{i}", "ip": f"10.0.0.{i}", "ssh_port": 22, "cert_user": "cert", "key": f"/k/n{i}",
            "distro_family": random.choice(["debian", "arch"]),
            "services": [{"name": "nginx", "template": "nginx"}] * random.randint(0, 2),
            "enrolled_at": "2026-12-11T00:00:00Z"}


def cert(i):
    return {"id": f"c{i}", "node": f"n{random.randint(0, 3)}", "service": "nginx",
            "type": random.choice(["server", "client"]), "cn": f"c{i}.test", "sans": [f"c{i}.test"],
            "peers": [], "profile": "default", "enabled": True, "created_at": "2026-12-11T00:00:00Z"}


def route(i):
    return {"name": f"r{i}", "domain": f"r{i}.test", "outreach_node": "n0", "app_node": "n1",
            "app_ip": "10.0.0.1", "app_port": 8443, "app_cert_name": f"app_r{i}",
            "outreach_cert": f"outreach_r{i}.test",
            "outreach_members": [{"node": "n0", "cert": f"outreach_r{i}.test"}],
            "app_members": [{"node": "n1", "cert": f"app_r{i}", "ip": "10.0.0.1"}],
            "service": "nginx", "profile": "default", "created_at": "2026-12-11T00:00:00Z"}


def mutate(d, changes):
    d = json.loads(json.dumps(d))
    for _ in range(changes):
        op = random.choice(["addc", "rmc", "addr", "rmr", "addn", "rmn", "svc", "en", "prof", "grp"])
        if op == "addc":
            d["certs"].append(cert(random.randint(50, 99)))
        elif op == "rmc" and d["certs"]:
            d["certs"].pop(random.randrange(len(d["certs"])))
        elif op == "addr":
            d["routes"].append(route(random.randint(50, 99)))
        elif op == "rmr" and d["routes"]:
            d["routes"].pop(random.randrange(len(d["routes"])))
        elif op == "addn":
            d["nodes"].append(node(random.randint(50, 99)))
        elif op == "rmn" and d["nodes"]:
            d["nodes"].pop(random.randrange(len(d["nodes"])))
        elif op == "svc" and d["nodes"]:
            random.choice(d["nodes"])["services"].append(
                {"name": "haproxy", "template": "haproxy", "reload": "systemctl reload haproxy"})
        elif op == "en" and d["certs"]:
            random.choice(d["certs"])["enabled"] = False
        elif op == "prof" and d["routes"]:
            random.choice(d["routes"])["profile"] = "long"
        elif op == "grp" and d["certs"]:
            random.choice(d["certs"])["group"] = "g1"
    return d


def run(seed, count, changes, tmp):
    random.seed(seed)
    same = 0
    a, b = os.path.join(tmp, "a.json"), os.path.join(tmp, "b.json")
    for _ in range(count):
        d = {"schema": 2, "nodes": [node(i) for i in range(random.randint(0, 4))],
             "routes": [route(i) for i in range(random.randint(0, 3))],
             "certs": [cert(i) for i in range(random.randint(0, 5))]}
        for path, doc in ((a, d), (b, mutate(d, random.randint(1, changes)))):
            with open(path, "w") as f:
                f.write(subprocess.run(["jq", "-S", "."], input=json.dumps(doc), capture_output=True,
                                       text=True, check=True).stdout)
        gnu = subprocess.run(["diff", "-u", "--label", "nodes.json", "--label", "nodes.json (proposed)", a, b],
                             capture_output=True, text=True).stdout
        ours = subprocess.run([UDIFF, a, b], capture_output=True, text=True, check=True).stdout
        same += gnu == ours
    return same


with tempfile.TemporaryDirectory() as tmp:
    single = run(1, 1000, 1, tmp)
    multi = run(2, 500, 3, tmp)
print(f"single changes: {single}/1000 identical to GNU diff; several changes: {multi}/500")
sys.exit(0 if single == 1000 and multi >= 490 else 1)
