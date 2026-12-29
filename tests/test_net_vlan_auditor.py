import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from net_vlan_auditor import Port, audit_ports, load_ports, store, summary  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
ALLOWED = {10, 20, 30, 40}


def port(**kw):
    base = dict(device="SW1", port="Gi0/1", mode="access", access_vlan=10, native_vlan=None,
                allowed_vlans=[], voice_vlan=None, status="up")
    base.update(kw)
    return Port(**base)


def rules(findings):
    return {f.rule for f in findings}


class TestVlanAuditor(unittest.TestCase):
    def test_clean_access_and_trunk(self):
        ports = [port(), port(port="Gi0/2", mode="trunk", access_vlan=None, native_vlan=999, allowed_vlans=[10, 20])]
        self.assertEqual(audit_ports(ports, ALLOWED), [])

    def test_policy_violations(self):
        findings = audit_ports([port(access_vlan=99)], ALLOWED)
        self.assertIn("access-vlan-not-allowed", rules(findings))
        findings = audit_ports([port(voice_vlan=10)], ALLOWED)
        self.assertIn("voice-equals-data-vlan", rules(findings))
        findings = audit_ports([port(mode="trunk", access_vlan=None, native_vlan=1, allowed_vlans=[1, 10])], ALLOWED)
        self.assertIn("native-vlan-1", rules(findings))
        self.assertIn("native-in-allowed", rules(findings))

    def test_duplicate_and_down_port(self):
        findings = audit_ports([port(), port(access_vlan=99, status="admin-down")], ALLOWED)
        found = rules(findings)
        self.assertIn("duplicate-port", found)
        self.assertNotIn("access-vlan-not-allowed", found)  # admin-down is skipped for policy

    def test_sample_and_sqlite(self):
        ports = load_ports(ROOT / "samples" / "ports.csv")
        findings = audit_ports(ports, ALLOWED)
        found = rules(findings)
        self.assertIn("access-vlan-not-allowed", found)
        self.assertIn("voice-equals-data-vlan", found)
        self.assertIn("duplicate-port", found)
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "audit.db"
            store(db, ports, findings, ALLOWED)
            self.assertTrue(any(rule == "duplicate-port" for _, rule, _ in summary(db)))


if __name__ == "__main__":
    unittest.main()
