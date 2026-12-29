# net-vlan-auditor

**Switchport & VLAN policy auditor — Python + SQL (SQLite)**

Exports drift: a port documented as VLAN 20 in the spreadsheet is really on VLAN 99, a trunk still allows the native VLAN, a voice port sits on its data VLAN. This tool audits a switchport inventory CSV against a simple policy and reports every mismatch — offline, read-only, no switch access.

Rules include: duplicate device+port rows, access VLAN outside policy, voice VLAN equal to data VLAN, trunk with an empty allowed list, native VLAN inside the allowed list, native VLAN 1, leftover trunk config on access ports, and VLAN IDs outside 1–4094. Admin-down ports are inventoried but skipped for live policy checks.

> **Sample data:** `samples/ports.csv` is **synthetic** — invented switches, ports and VLANs, with a few deliberate mistakes for the auditor to find.

## Run

```bash
python3 src/net_vlan_auditor.py --csv samples/ports.csv --db vlan-audit.db --allowed-vlans 10,20,30,40
```

Exit code is `1` when any policy **error** is found, otherwise `0`. The inventory and findings are stored in SQLite (`ports`, `vlan_findings` tables) for follow-up SQL queries.

### Input format

CSV header: `device,port,mode,access_vlan,native_vlan,allowed_vlans,voice_vlan,status`
`allowed_vlans` is `;`-separated for trunks; empty fields mean "none".

## Test

Standard library only:

```bash
python3 -m unittest discover -s tests -v
```

## Limitations

- Audits the CSV you give it — export fresh inventory (`show interfaces switchport`-style output reshaped to CSV) or results go stale.
- Policy is intentionally simple (allowed access VLANs + trunk hygiene). Per-device or per-site policies are a natural next step.

## License

MIT — see `LICENSE`.
