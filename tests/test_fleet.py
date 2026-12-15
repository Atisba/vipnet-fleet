import json
import os
import tempfile
import shutil
import subprocess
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

    def test_rpm_discovery_in_local_with_external_dst(self):
        repo = self.base / "program"
        local = repo / "local"
        local.mkdir(parents=True)
        rpm = local / fleet.RPM_NAME
        rpm.write_text("synthetic RPM filename only")
        with patch.object(fleet, "__file__", str(repo / "vipnet_fleet.py")):
            mapping, found = fleet.find_files(require_rpm=True)
        self.assertEqual(mapping, self.mapping)
        self.assertEqual(found, rpm)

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

    def test_default_menu_exit_never_reads_files_or_scans(self):
        for args in ([], ["--apply"]):
            with self.subTest(args=args), \
                 patch("sys.argv", ["vipnet_fleet.py", "--config", str(self.config_path)] + args), \
                 patch.object(fleet.os, "geteuid", return_value=1000), \
                 patch("builtins.input", side_effect=["invalid", "0"]), \
                 patch.object(fleet, "find_files") as files, \
                 patch.object(fleet, "scan_networks") as scan, \
                 patch.object(fleet, "load_passwords") as passwords, \
                 redirect_stdout(StringIO()) as output:
                fleet.main()
                self.assertIn("Выберите действие", output.getvalue())
                self.assertIn("Неверный выбор", output.getvalue())
                for number in range(8):
                    self.assertIn(f"{number} —", output.getvalue())
                files.assert_not_called()
                scan.assert_not_called()
                passwords.assert_not_called()

    def test_menu_eof_never_scans(self):
        with patch("sys.argv", ["vipnet_fleet.py", "--config", str(self.config_path)]), \
             patch.object(fleet.os, "geteuid", return_value=1000), \
             patch("builtins.input", side_effect=EOFError), \
             patch.object(fleet, "find_files") as files, \
             patch.object(fleet, "scan_networks") as scan, \
             redirect_stdout(StringIO()):
            with self.assertRaises(SystemExit):
                fleet.main()
            files.assert_not_called()
            scan.assert_not_called()

    def test_audit_never_calls_update_or_password_loader(self):
        for args in ([], ["--audit"]):
            with self.subTest(args=args), \
                 patch("sys.argv", ["vipnet_fleet.py", "--config", str(self.config_path)] + args), \
                 patch.object(fleet.os, "geteuid", return_value=1000), \
                 patch("builtins.input", return_value="7") as menu_input, \
                 patch.object(fleet, "scan_networks", return_value=[]) as scan, \
                 patch.object(fleet, "find_files", wraps=fleet.find_files) as files, \
                 patch.object(fleet, "load_passwords") as passwords, \
                 patch.object(fleet, "update_one") as update, \
                 redirect_stdout(StringIO()):
                with self.assertRaisesRegex(SystemExit, "SSH-порт не найден"):
                    fleet.main()
                files.assert_called_once_with(require_rpm=False)
                scan.assert_called_once_with(fleet.DEFAULT_NETWORKS)
                passwords.assert_not_called()
                update.assert_not_called()
                if args:
                    menu_input.assert_not_called()
                else:
                    menu_input.assert_called_once_with("Выбор: ")

    def test_audit_with_host_returns_report_without_update(self):
        item = dict(self.item, service_before_status="", status="OK",
                    dst=self.mapping["123"].name, name_changed=False, outcome="")
        with patch("sys.argv", ["vipnet_fleet.py", "--config", str(self.config_path), "--audit"]), \
             patch.object(fleet.os, "geteuid", return_value=1000), \
             patch.object(fleet, "scan_networks", return_value=[item["ip"]]), \
             patch.object(fleet, "inspect", return_value=item) as inspect, \
             patch.object(fleet.getpass, "getpass", return_value="") as passwords, \
             patch.object(fleet, "load_passwords") as dst_passwords, \
             patch.object(fleet, "detect_vipnet_duplicates", return_value=({}, {})), \
             patch.object(fleet, "export_report") as report, \
             patch.object(fleet, "final_report") as final_report, \
             patch.object(fleet, "update_one") as update, \
             patch("builtins.input") as menu_input, \
             redirect_stdout(StringIO()):
            fleet.main()
            inspect.assert_called_once_with(item["ip"], "", self.mapping)
            report.assert_called_once_with([item], "inventory")
            final_report.assert_called_once_with([item])
            passwords.assert_called_once()
            dst_passwords.assert_not_called()
            update.assert_not_called()
            menu_input.assert_not_called()

    def test_dst_only_modes_without_rpm(self):
        for choice, handler_name in (("3", "repair_dst_mode"), ("6", "manual_assign_dst_mode")):
            with self.subTest(choice=choice), \
                 patch("sys.argv", ["vipnet_fleet.py", "--config", str(self.config_path)]), \
                 patch.object(fleet.os, "geteuid", return_value=1000), \
                 patch("builtins.input", return_value=choice), \
                 patch.object(fleet, "find_files", wraps=fleet.find_files) as files, \
                 patch.object(fleet, "load_passwords", return_value=({}, None)) as passwords, \
                 patch.object(fleet, handler_name) as handler, \
                 patch.object(fleet, "scan_networks") as scan, \
                 redirect_stdout(StringIO()):
                fleet.main()
                files.assert_called_once_with(require_rpm=False)
                passwords.assert_called_once_with(self.mapping)
                handler.assert_called_once_with(self.mapping, {})
                scan.assert_not_called()

    def test_update_modes_require_rpm_before_network_activity(self):
        for choice in ("1", "2", "4", "5"):
            with self.subTest(choice=choice), \
                 patch("sys.argv", ["vipnet_fleet.py", "--config", str(self.config_path)]), \
                 patch.object(fleet.os, "geteuid", return_value=1000), \
                 patch("builtins.input", return_value=choice) as menu_input, \
                 patch.object(fleet, "find_files", side_effect=SystemExit("Missing RPM")) as files, \
                 patch.object(fleet, "scan_networks") as scan, \
                 patch.object(fleet, "load_passwords") as passwords, \
                 redirect_stdout(StringIO()):
                with self.assertRaisesRegex(SystemExit, "Missing RPM"):
                    fleet.main()
                files.assert_called_once_with(require_rpm=True)
                menu_input.assert_called_once_with("Выбор: ")
                scan.assert_not_called()
                passwords.assert_not_called()


class EasySetupTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.conf = self.root / "conf"
        self.conf.mkdir()
        source = Path(__file__).resolve().parents[1]
        for name in ("settings.example.ini", "dst-passwords.example.csv"):
            shutil.copyfile(source / "conf" / name, self.conf / name)
        shutil.copyfile(source / "setup.sh", self.root / "setup.sh")
        self.ini = self.conf / "settings.ini"

    def fill_ini(self):
        sample = (self.conf / "settings.example.ini").read_text(encoding="utf-8")
        values = {"dst_prefix": "TEST_Client_", "networks": "192.168.56.0/24, 192.168.57.0/24",
                  "key_issued_cutoff": "2025-01-01", "control_node_id": "AABB0001",
                  "control_node_name": "Test gateway", "control_node_ip": "192.0.2.1",
                  "service_host": "service.example.invalid"}
        for key, value in values.items():
            sample = sample.replace(f"{key} =\n", f"{key} = {value}\n")
        self.ini.write_text(sample, encoding="utf-8")
        return sample

    def run_setup(self):
        return subprocess.run(["sh", str(self.root / "setup.sh"), "--init-only"], cwd=self.root,
                              check=True, capture_output=True, text=True)

    def test_setup_creates_private_files_and_is_idempotent(self):
        setup_result = self.run_setup()
        self.assertIn(str(self.root / "local/dst") + "/", setup_result.stdout)
        self.assertIn(str(self.ini), setup_result.stdout)
        self.assertIn(str(self.conf / "dst-passwords.csv"), setup_result.stdout)
        passwords = self.conf / "dst-passwords.csv"
        self.assertEqual(self.ini.read_bytes(), (self.conf / "settings.example.ini").read_bytes())
        self.assertEqual(passwords.read_bytes(), (self.conf / "dst-passwords.example.csv").read_bytes())
        self.assertEqual(self.ini.stat().st_mode & 0o777, 0o600)
        self.assertEqual(passwords.stat().st_mode & 0o777, 0o600)
        self.assertTrue((self.root / "local/dst").is_dir())
        self.ini.write_text("local edit")
        passwords.write_text("local edit")
        self.run_setup()
        self.assertEqual(self.ini.read_text(), "local edit")
        self.assertEqual(passwords.read_text(), "local edit")

    def test_legacy_config_preserved(self):
        legacy = self.root / "config.local.json"
        legacy.write_text("legacy")
        self.run_setup()
        self.assertEqual(legacy.read_text(), "legacy")
        self.assertFalse(self.ini.exists())
        self.assertEqual(fleet.resolve_config_path(directory=self.root), legacy)
        self.ini.touch()
        with self.assertRaises(ValueError):
            fleet.resolve_config_path(directory=self.root)
        self.assertEqual(fleet.resolve_config_path(explicit=legacy), legacy)

    def test_no_config_instructs_setup(self):
        with self.assertRaisesRegex(ValueError, "setup.sh"):
            fleet.resolve_config_path(directory=self.root)

    def test_unfilled_template_cannot_start(self):
        self.run_setup()
        with self.assertRaises(ValueError) as error:
            fleet.load_config(self.ini)
        message = str(error.exception)
        for field in ("dst_prefix", "networks", "key_issued_cutoff", "control_node_id",
                      "control_node_name", "control_node_ip", "service_host"):
            self.assertIn(field, message)
        self.assertIn("vipnetclient list --nodes", message)
        self.assertIn("conf/settings.example.ini", message)

    def test_commented_ini_loads_scope_and_safe_defaults(self):
        self.fill_ini()
        self.assertEqual(fleet.resolve_config_path(directory=self.root), self.ini)
        fleet.load_config(self.ini)
        self.assertEqual(fleet.DST_DIR, self.root / "local/dst")
        self.assertEqual(fleet.CONFIG_DIR, self.conf)
        self.assertEqual(fleet.DEFAULT_NETWORKS, ("192.168.56.0/24", "192.168.57.0/24"))
        self.assertEqual(fleet.KEY_ISSUED_CUTOFF, date(2025, 1, 1))
        self.assertFalse(fleet.ALLOW_NEW_HOST_KEYS)
        self.assertFalse(fleet.ALLOW_UNVERIFIED_PASSWORDS)
        self.assertFalse(fleet.ALLOW_CHANGED_PREFIX)

    def test_bad_ini_values_fail_closed(self):
        sample = self.fill_ini()
        for value in (sample.replace("allow_new_host_keys = no", "allow_new_host_keys = maybe"),
                      sample.replace("192.168.56.0/24, 192.168.57.0/24", "8.8.8.0/24"),
                      sample + "\n[DEFAULT]\nssh_user=root\n",
                      sample + "\npassword = test\n",
                      sample.replace("ssh_port = 22", "ssh_port = 22\nssh_port = 23")):
            with self.subTest(value=value[-100:]):
                self.ini.write_text(value)
                with self.assertRaises(ValueError):
                    fleet.load_config(self.ini)

    def test_password_csv_next_to_ini(self):
        self.fill_ini()
        fleet.load_config(self.ini)
        passwords = self.conf / "dst-passwords.csv"
        passwords.write_text("client_id;dst_file;password;source_pdf;review_status\n123;TEST_Client_123.dst;0123456789ABCD;example;ПРОВЕРЕНО\n")
        passwords.chmod(0o600)
        creds, path = fleet.load_passwords({"123": self.root / "local/dst/TEST_Client_123.dst"})
        self.assertEqual(path, passwords)
        self.assertTrue(fleet.credential_allowed(creds["123"]))

    def test_check_config_does_not_connect_or_apply(self):
        self.fill_ini()
        with patch("sys.argv", ["vipnet_fleet.py", "--config", str(self.ini), "--check-config"]), \
             patch.object(fleet.os, "geteuid", return_value=1000), \
             patch.object(fleet, "find_files", return_value=({"123": Path("test.dst")}, None)), \
             patch.object(fleet, "load_passwords", return_value=({}, None)), \
             patch.object(fleet, "scan_networks") as scan, \
             patch.object(fleet, "connect") as connect, \
             patch.object(fleet, "update_one") as update, \
             redirect_stdout(StringIO()):
            fleet.main()
            scan.assert_not_called()
            connect.assert_not_called()
            update.assert_not_called()


if __name__ == "__main__":
    unittest.main()
