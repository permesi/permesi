#!/usr/bin/env python3
"""Checks the alert rules, and that alerts and dashboard ask only for metrics that exist.

A renamed metric would otherwise leave an alert that never fires. The names come from the source of
the services; promtool, from the official Prometheus image, reads the queries.
"""
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
IMAGE = "docker.io/prom/prometheus:v3.5.0"
RULES = ROOT / "contrib/prometheus"
DASHBOARD = ROOT / "contrib/grafana/permesi.json"


def promtool(folder, *command):
    subprocess.run(["podman", "run", "--rm", "--volume", f"{folder}:/rules:ro", "--workdir", "/rules",
                    "--entrypoint", "promtool", IMAGE, *command], check=True)


def reported():
    """The names in the source, without the service."""
    names = set()
    for folder in ("crates/service_utils/src", "services/permesi/src/api"):
        for path in (ROOT / folder).rglob("*.rs"):
            text = path.read_text()
            names.update(re.findall(r'Series::(?:counter|gauge)\(\s*"(\w+)"', text))
            names.update(re.findall(r"# TYPE (?:\{prefix\}|permesi)_(\w+) ", text))
            names.update("email_" + name for name in re.findall(r'gauge\(\s*out,\s*"(\w+)"', text))
    names.discard("db_connections_")
    return names | {"db_connections_" + name for name in ("open", "in_use", "max")}


def main():
    panels = json.loads(DASHBOARD.read_text())["panels"]
    queries = [target["expr"] for panel in panels for target in panel["targets"]]
    known, asked = reported(), RULES.joinpath("alerts.yml").read_text() + "\n".join(queries)
    used = set(re.findall(r"(?:permesi|genesis)\)?_([a-z_]+[a-z])", asked))
    missing = {name for name in used if re.sub(r"_(bucket|sum|count)$", "", name) not in known}
    if missing:
        sys.exit(f"No service reports: {', '.join(sorted(missing))}")
    promtool(RULES, "check", "rules", "alerts.yml")
    promtool(RULES, "test", "rules", "alerts.test.yml")
    with tempfile.TemporaryDirectory() as folder:
        rules = [{"record": f"panel:{number}", "expr": query.replace("$__rate_interval", "5m").replace("$job", ".+")}
                 for number, query in enumerate(queries)]
        Path(folder, "dashboard.json").write_text(json.dumps({"groups": [{"name": "dashboard", "rules": rules}]}))
        Path(folder).chmod(0o755)
        promtool(folder, "check", "rules", "dashboard.json")
    print(f"{len(used)} metrics in {len(queries)} queries and the alerts, all reported")


if __name__ == "__main__":
    main()
