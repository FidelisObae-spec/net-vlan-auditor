#!/usr/bin/env python3
"""Audit a switchport/VLAN inventory against a simple VLAN policy.

Reads a CSV export of ports (offline), checks each port against a
policy, stores the inventory and findings in SQLite (SQL) and prints
a reviewable report. Never connects to a switch.

All data in ``samples/`` is synthetic and labelled as such.
"""
from __future__ import annotations

import argparse
import csv
import sqlite3
import sys
from dataclasses import dataclass
from pathlib import Path


@dataclass
class Port:
    device: str
    port: str
    mode: str
    access_vlan: int | None
    native_vlan: int | None
    allowed_vlans: list[int]
    voice_vlan: int | None
    status: str


@dataclass
class Finding:
    severity: str  # error | warning
    rule: str
    device: str
    port: str
    message: str


def _int_or_none(value: str) -> int | None:
    value = (value or "").strip()
    return int(value) if value else None


def _vlan_list(value: str) -> list[int]:
    out = []
    for part in (value or "").replace(",", ";").split(";"):
        part = part.strip()
        if part:
            out.append(int(part))
    return out


def load_ports(csv_path: Path) -> list[Port]:
    lines = [ln for ln in csv_path.read_text(encoding="utf-8").splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    ports = []
    for row in csv.DictReader(lines):
        ports.append(Port(
            device=row["device"].strip(),
            port=row["port"].strip(),
            mode=row["mode"].strip().lower(),
            access_vlan=_int_or_none(row.get("access_vlan", "")),
            native_vlan=_int_or_none(row.get("native_vlan", "")),
            allowed_vlans=_vlan_list(row.get("allowed_vlans", "")),
            voice_vlan=_int_or_none(row.get("voice_vlan", "")),
            status=row.get("status", "up").strip().lower() or "up",
        ))
    return ports


def _check_vlan_range(findings: list[Finding], port: Port, label: str, vlan: int | None) -> None:
    if vlan is not None and not (1 <= vlan <= 4094):
        findings.append(Finding("error", "vlan-out-of-range", port.device, port.port, f"{label} VLAN {vlan} is outside 1-4094"))


def audit_ports(ports: list[Port], allowed_vlans: set[int]) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for p in ports:
        key = (p.device, p.port)
        if key in seen:
            findings.append(Finding("error", "duplicate-port", p.device, p.port, "same device+port appears more than once in the inventory"))
        seen.add(key)
        _check_vlan_range(findings, p, "access", p.access_vlan)
        _check_vlan_range(findings, p, "native", p.native_vlan)
        _check_vlan_range(findings, p, "voice", p.voice_vlan)
        for v in p.allowed_vlans:
            _check_vlan_range(findings, p, "allowed", v)
        if p.status == "admin-down":
            continue  # down ports carry no live policy risk; still inventoried
        if p.mode == "access":
            if p.access_vlan is None:
                findings.append(Finding("error", "access-missing-vlan", p.device, p.port, "access port has no access VLAN"))
            elif p.access_vlan not in allowed_vlans:
                findings.append(Finding("error", "access-vlan-not-allowed", p.device, p.port, f"access VLAN {p.access_vlan} is not in policy {sorted(allowed_vlans)}"))
            if p.allowed_vlans:
                findings.append(Finding("warning", "access-with-trunk-fields", p.device, p.port, "access port lists allowed VLANs (trunk config left behind?)"))
            if p.voice_vlan is not None and p.access_vlan == p.voice_vlan:
                findings.append(Finding("error", "voice-equals-data-vlan", p.device, p.port, "voice VLAN equals data/access VLAN"))
        elif p.mode == "trunk":
            if not p.allowed_vlans:
                findings.append(Finding("error", "trunk-missing-allowed", p.device, p.port, "trunk has an empty allowed-VLAN list"))
            if p.native_vlan is not None and p.native_vlan in p.allowed_vlans:
                findings.append(Finding("warning", "native-in-allowed", p.device, p.port, f"native VLAN {p.native_vlan} is also in the allowed list"))
            if p.native_vlan == 1:
                findings.append(Finding("warning", "native-vlan-1", p.device, p.port, "trunk native VLAN is 1; use a dedicated unused native VLAN"))
        elif p.mode:
            findings.append(Finding("error", "unknown-mode", p.device, p.port, f"mode '{p.mode}' is not access/trunk"))
    return findings


def store(db_path: Path, ports: list[Port], findings: list[Finding], allowed_vlans: set[int]) -> None:
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS ports (
                device TEXT, port TEXT, mode TEXT, access_vlan INTEGER,
                native_vlan INTEGER, allowed_vlans TEXT, voice_vlan INTEGER, status TEXT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS vlan_findings (
                severity TEXT, rule TEXT, device TEXT, port TEXT, message TEXT, allowed_policy TEXT
            )
            """
        )
        conn.executemany(
            "INSERT INTO ports VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            [(p.device, p.port, p.mode, p.access_vlan, p.native_vlan, ";".join(map(str, p.allowed_vlans)), p.voice_vlan, p.status) for p in ports],
        )
        conn.executemany(
            "INSERT INTO vlan_findings VALUES (?, ?, ?, ?, ?, ?)",
            [(f.severity, f.rule, f.device, f.port, f.message, ",".join(map(str, sorted(allowed_vlans)))) for f in findings],
        )
        conn.commit()
    finally:
        conn.close()


def summary(db_path: Path) -> list[tuple[str, str, int]]:
    conn = sqlite3.connect(db_path)
    try:
        return conn.execute(
            "SELECT severity, rule, COUNT(*) FROM vlan_findings GROUP BY severity, rule ORDER BY severity, rule"
        ).fetchall()
    finally:
        conn.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit switchport/VLAN inventory against a VLAN policy (offline, SQLite-backed).")
    parser.add_argument("--csv", required=True, help="Ports CSV (see samples/ports.csv)")
    parser.add_argument("--db", default="vlan-audit.db", help="SQLite database file")
    parser.add_argument("--allowed-vlans", default="10,20,30,40", help="Comma-separated VLANs allowed on access ports")
    args = parser.parse_args(argv)

    allowed = {int(v) for v in args.allowed_vlans.split(",") if v.strip()}
    ports = load_ports(Path(args.csv))
    findings = audit_ports(ports, allowed)
    store(Path(args.db), ports, findings, allowed)

    for f in findings:
        print(f"{f.severity:8} {f.rule:28} {f.device}/{f.port} :: {f.message}")
    if not findings:
        print("no findings - inventory matches policy")
    errors = sum(1 for f in findings if f.severity == "error")
    warnings = len(findings) - errors
    print(f"\n{len(ports)} ports audited | {errors} error(s), {warnings} warning(s)")
    if findings:
        print("\nFindings by severity/rule (SQL):")
        for severity, rule, count in summary(Path(args.db)):
            print(f"  {severity:8} {rule:28} {count}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
