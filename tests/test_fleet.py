import json
import os
import tempfile
import unittest
from contextlib import contextmanager, redirect_stdout
from datetime import date
from io import StringIO
from pathlib import Path
from unittest.mock import patch, Mock

import vipnet_fleet as fleet


def info(issued="2024-12-31", node="EXAMPLE_Client_123", host_id="AABBCCDD"):
    return f"Host name: {node}\nHost ID: {host_id}\nKeys issued on: {issued}\n"


class FleetTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.config = {
            "dst_dir": "dst", "dst_prefix": "EXAMPLE_Client_", "networks": ["192.168.56.0/24"],
            "key_issued_cutoff": "2025-01-01", "control_node_id": "AABB0001",
            "control_node_name": "Test gateway", "control_node_ip": "192.0.2.1",
            "service_host": "service.example.invalid",
        }
        self.config_path = self.base / "config.local.json"
        self.configure()
        self.dst = self.base / "dst"
        self.dst.mkdir()
        self.mapping = {"123": self.dst / "EXAMPLE_Client_123.dst"}
        self.mapping["123"].write_text("synthetic test data only")
        self.item = {"ip": "192.168.56.2", "hostname": "test-host", "node": "EXAMPLE_Client_123",
                     "host_id": "AABBCCDD", "info": info(), "keys_issued_on": "2024-12-31",
                     "os": "altlinux 9", "client_id": "123"}

    def configure(self):
        self.config_path.write_text(json.dumps(self.config))
        fleet.load_config(self.config_path)

    def test_config_uses_relative_path(self):
        self.assertEqual(fleet.DST_DIR, self.base / "dst")
        self.assertFalse(fleet.ALLOW_NEW_HOST_KEYS)
        self.assertFalse(fleet.ALLOW_CHANGED_PREFIX)
        self.assertFalse(fleet.ALLOW_UNVERIFIED_PASSWORDS)

    def test_config_fails_closed(self):
        for key, invalid in (("networks", []), ("networks", ["8.8.8.0/24"]), ("networks", ["10.0.0.0/8"]),
                             ("allow_new_host_keys", "false"), ("control_node_id", "bad"),
                             ("key_issued_cutoff", "bad"), ("dst_prefix", "../Client_")):
            with self.subTest(key=key, invalid=invalid):
                original = self.config.copy()
                self.config[key] = invalid
                with self.assertRaises(ValueError):
                    self.configure()
                self.config = original

    def test_unknown_config_key_is_rejected(self):
        self.config["password"] = "synthetic"
        with self.assertRaises(ValueError):
            self.configure()

    def test_scope_rejects_outside_ip_before_ssh(self):
        with patch.object(fleet.paramiko, "SSHClient", create=True) as ssh:
            with self.assertRaises(ValueError):
                fleet.connect("192.168.57.1", None)
            ssh.assert_not_called()

    def test_scope_rejects_outside_network_before_scan(self):
        with patch.object(fleet, "can_connect") as connect:
            with self.assertRaises(ValueError):
                fleet.scan_networks(["192.168.57.0/24"])
            connect.assert_not_called()

    def test_date_strictly_before_cutoff(self):
        self.assertEqual(fleet.key_date_status(info())[1], "OK")
        for value in ("2025-01-01", "2025-12-31", "2024-02-31", "unknown"):
            self.assertNotEqual(fleet.key_date_status(info(value))[1], "OK")
        self.assertIsNone(fleet.parse_keys_issued_on(info() + "Keys issued on: 2024-12-30\n"))
        self.assertEqual(fleet.parse_keys_issued_on(info("2024-12-31 01:02:03")), date(2024, 12, 31))

    def test_lookup_requires_host_name_field(self):
        self.assertEqual(fleet.extract_node_name(info(), self.mapping), ("123", "OK"))
        self.assertNotEqual(fleet.extract_node_name("Other: EXAMPLE_Client_123", self.mapping)[1], "OK")
        self.assertNotEqual(fleet.extract_node_name(info(node="EXAMPLE_Client_999"), self.mapping)[1], "OK")

    def test_duplicate_dst_rejected(self):
        other = self.dst / "duplicate"
        other.mkdir()
        (other / self.mapping["123"].name).touch()
        with self.assertRaises(SystemExit):
            fleet.find_files(require_rpm=False)

    def test_audit_file_discovery_without_rpm(self):
        mapping, rpm = fleet.find_files(require_rpm=False)
        self.assertEqual(mapping, self.mapping)
        self.assertIsNone(rpm)

    def test_duplicate_host_id_conflict_includes_current_keys(self):
        rows = [dict(self.item), dict(self.item, ip="192.168.56.3", client_id="124", keys_issued_on="2025-01-01")]
        hosts, clients = fleet.detect_vipnet_duplicates(rows)
        self.assertEqual(set(hosts), {"AABBCCDD"})
        self.assertFalse(clients)
        self.assertTrue(all(r["outcome"] == "КОНФЛИКТ VIPNET ID" for r in rows))

    def test_duplicate_client_id_conflict_even_with_different_host_ids(self):
        rows = [dict(self.item), dict(self.item, ip="192.168.56.3", host_id="11223344")]
        hosts, clients = fleet.detect_vipnet_duplicates(rows)
        self.assertFalse(hosts)
        self.assertEqual(set(clients), {"123"})
        self.assertTrue(all(r["outcome"] == "КОНФЛИКТ VIPNET ID" for r in rows))

    def test_malformed_client_id_not_a_crash(self):
        self.assertEqual(fleet.detect_vipnet_duplicates([dict(self.item, client_id="bad")]), ({}, {}))

    def test_credentials_review_guard(self):
        self.assertFalse(fleet.credential_allowed({"review_status": ""}))
        self.assertTrue(fleet.credential_allowed({"review_status": "ПРОВЕРЕНО"}))
        self.config["allow_unverified_passwords"] = True
        self.configure()
        self.assertTrue(fleet.credential_allowed({"review_status": ""}))

    def test_password_csv_weak_permissions_are_rejected(self):
        p = self.dst / fleet.PASSWORD_CSV_NAME
        p.write_text("client_id;dst_file;password;source_pdf;review_status\n")
        p.chmod(0o644)
        with self.assertRaises(SystemExit):
            fleet.load_passwords(self.mapping)

    def test_password_csv_id_mismatch_rejected(self):
        p = self.dst / fleet.PASSWORD_CSV_NAME
        p.write_text("client_id;dst_file;password;source_pdf;review_status\n123;EXAMPLE_Client_124.dst;0123456789ABCD;example;ПРОВЕРЕНО\n")
        p.chmod(0o600)
        with self.assertRaises(SystemExit):
            fleet.load_passwords(self.mapping)

    def test_control_node_details_and_missing_node(self):
        output = "AABB0001 server* 192.0.2.1 Test gateway\n"
        nodes = fleet.parse_vipnet_nodes(output)
        self.assertEqual(nodes["AABB0001"]["name"], "Test gateway")
        item = {}
        with patch.object(fleet, "read_vipnet_nodes", return_value=nodes):
            self.assertTrue(fleet.verify_control_node(None, item, attempts=1)[0])
        with patch.object(fleet, "read_vipnet_nodes", return_value={}):
            self.assertFalse(fleet.verify_control_node(None, item, attempts=1)[0])

    def test_after_dns_failure_no_ping(self):
        with patch.object(fleet, "run", return_value=(2, "")) as run:
            item = {}
            self.assertFalse(fleet.check_service(None, item, "after"))
            self.assertEqual(run.call_count, 1)
            self.assertEqual(item["service_after_status"], "DNS ОШИБКА")

    def test_no_update_when_host_id_changed(self):
        @contextmanager
        def connection(*args):
            yield Mock(), 0, info(host_id="11223344")
        with patch.object(fleet, "connect_for_update", connection), patch.object(fleet, "stage_files") as stage:
            result, _ = fleet.update_one(self.item, "", "", "", Path("dummy.rpm"), self.mapping)
            self.assertFalse(result)
            stage.assert_not_called()

    def test_no_update_when_date_unknown(self):
        @contextmanager
        def connection(*args):
            yield Mock(), 0, info(issued="unknown")
        with patch.object(fleet, "connect_for_update", connection), patch.object(fleet, "stage_files") as stage:
            result, _ = fleet.update_one(self.item, "", "", "", Path("dummy.rpm"), self.mapping)
            self.assertFalse(result)
            stage.assert_not_called()

    def test_report_private_permissions(self):
        path = self.base / "report.csv"
        with fleet.private_text_file(path, "utf-8") as handle:
            handle.write("synthetic")
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_default_audit_never_calls_update_or_password_loader(self):
        with patch("sys.argv", ["vipnet_fleet.py", "--config", str(self.config_path)]), \
             patch.object(fleet.os, "geteuid", return_value=1000), \
             patch.object(fleet, "scan_networks", return_value=[]), \
             patch.object(fleet, "load_passwords") as passwords, \
             patch.object(fleet, "update_one") as update, \
             redirect_stdout(StringIO()):
            with self.assertRaises(SystemExit):
                fleet.main()
            passwords.assert_not_called()
            update.assert_not_called()


if __name__ == "__main__":
    unittest.main()
