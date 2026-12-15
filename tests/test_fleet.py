import json
import csv
import os
import tempfile
import shutil
import subprocess
import unittest
from contextlib import contextmanager, redirect_stdout
from datetime import date
from io import StringIO
from pathlib import Path
from unittest.mock import patch, Mock, MagicMock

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

    def test_simple_password_csv_uses_client_number_and_hides_password(self):
        path = self.dst / fleet.PASSWORD_CSV_NAME
        path.write_text("client_id;password\n00123;0123456789ABCD\n", encoding="utf-8-sig")
        path.chmod(0o600)
        with redirect_stdout(StringIO()) as output:
            credentials, found = fleet.load_passwords(self.mapping)
        self.assertEqual(found, path)
        self.assertEqual(credentials["123"]["password"], "0123456789ABCD")
        self.assertTrue(fleet.credential_allowed(credentials["123"]))
        self.assertNotIn("0123456789ABCD", output.getvalue())
        self.assertIn("считаются сверенными", output.getvalue())

    def test_legacy_unverified_password_is_still_blocked(self):
        path = self.dst / fleet.PASSWORD_CSV_NAME
        path.write_text("client_id;dst_file;password;source_pdf;review_status\n123;EXAMPLE_Client_123.dst;0123456789ABCD;example;НЕ ПРОВЕРЕНО\n")
        path.chmod(0o600)
        credentials, _ = fleet.load_passwords(self.mapping)
        self.assertFalse(fleet.credential_allowed(credentials["123"]))

    def test_simple_password_csv_rejects_bad_rows(self):
        path = self.dst / fleet.PASSWORD_CSV_NAME
        path.touch(mode=0o600)
        for body in ("123;0123456789ABCD\n0123;0123456789ABCD\n",
                     "123\n", "123;too-short\n", "0;0123456789ABCD\n",
                     "-123;0123456789ABCD\n", "192.168.56.2;0123456789ABCD\n",
                     "123;0123456789ABCD;extra\n"):
            with self.subTest(body=body):
                path.write_text("client_id;password\n" + body)
                with self.assertRaises(SystemExit) as exc:
                    fleet.load_passwords(self.mapping)
                self.assertNotIn("0123456789ABCD", str(exc.exception))

    def test_incomplete_legacy_csv_is_not_treated_as_verified(self):
        path = self.dst / fleet.PASSWORD_CSV_NAME
        path.write_text("client_id;password;review_status\n123;0123456789ABCD;НЕ ПРОВЕРЕНО\n")
        path.chmod(0o600)
        with self.assertRaisesRegex(SystemExit, "Некорректные заголовки"):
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
                    dst=self.mapping["123"].name, name_changed=False, outcome="", ssh_fingerprint="")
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
            inspect.assert_called_once_with(item["ip"], "", self.mapping, audit=True)
            report.assert_called_once_with([item], "inventory")
            final_report.assert_called_once_with([item], "audit")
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

    def test_empty_info_fields_do_not_consume_next_line(self):
        empty = "Host name:\nHost ID:   \nKeys issued on:\nVPN status: Off\n"
        self.assertEqual(fleet.get_vipnet_field(empty, "Host name"), "")
        self.assertEqual(fleet.get_vipnet_field(empty, "Host ID"), "")
        self.assertIsNone(fleet.parse_keys_issued_on(empty))
        self.assertEqual(fleet.get_vipnet_field("Host ID  AABBCCDD\r\n", "Host ID"), "AABBCCDD")
        self.assertIsNone(fleet.parse_keys_issued_on(info() + "Keys issued on:\n"))

    def test_incomplete_credential_row_is_a_local_error(self):
        path = self.dst / fleet.PASSWORD_CSV_NAME
        path.write_text("client_id;dst_file;password;source_pdf;review_status\n123;EXAMPLE_Client_123.dst;0123456789ABCD\n")
        path.chmod(0o600)
        with self.assertRaisesRegex(SystemExit, "строке 2"):
            fleet.load_passwords(self.mapping)

    def test_retry_legacy_report_excludes_critical_and_outside_scope(self):
        with patch.object(fleet.Path, "cwd", return_value=self.base), redirect_stdout(StringIO()):
            old = self.base / "vipnet_2026_final_test.csv"
            old.write_text("ip;outcome;client_id\n192.168.56.2;ОШИБКА ROOT;123\n"
                           "192.168.56.3;ОШИБКА;124\n192.168.56.3;КЛЮЧИ НЕ УСТАНОВЛЕНЫ;124\n"
                           "192.168.56.4;ПРОВЕРИТЬ КЛЮЧИ/VPN;125\n"
                           "192.168.57.5;ОШИБКА;126\n")
            (self.base / "vipnet_fleet_audit_test.csv").write_text("ip;outcome;client_id\n192.168.56.5;КЛЮЧИ СТАРШЕ ПОРОГА;123\n")
            self.assertEqual(fleet.choose_hosts("5"), (["192.168.56.2"], True))
            self.assertEqual(fleet.last_report_matches_for_client("123", "192.168.56.2"), ["192.168.56.5"])

    def test_single_and_subnet_menu(self):
        with patch("builtins.input", return_value="192.168.56.2"), patch.object(fleet, "scan_networks") as scan:
            self.assertEqual(fleet.choose_hosts("1"), (["192.168.56.2"], False))
            scan.assert_not_called()
        with patch("builtins.input", return_value="192.168.56.0/28"), \
             patch.object(fleet, "scan_networks", return_value=["192.168.56.2"]) as scan:
            self.assertEqual(fleet.choose_hosts("4"), (["192.168.56.2"], True))
            scan.assert_called_once_with(("192.168.56.0/28",))

    def test_o_to_zero_retry_only_on_wrong_password(self):
        with patch.object(fleet, "install_dst_with_password", side_effect=[(1, "Wrong password"), (0, "OK")]) as install:
            self.assertEqual(fleet.install_dst_with_o0_retry(None, "test.dst", "O123456789ABCD"), (0, "OK", True))
            self.assertEqual(install.call_args_list[1].args[2], "0123456789ABCD")
        with patch.object(fleet, "install_dst_with_password", return_value=(1, "Other error")) as install:
            self.assertEqual(fleet.install_dst_with_o0_retry(None, "test.dst", "O123456789ABCD"), (1, "Other error", False))
            self.assertEqual(install.call_count, 1)

    def simulate_update(self, tty_results, installed_info=None, root_ok=True, install_result=(0, "", False)):
        """Synthetic full command flow, without executing a single remote command."""
        item = dict(self.item)
        ssh = Mock()
        commands = []
        fresh = info()
        result_info = installed_info if installed_info is not None else (
            info("2025-01-02") + "Keys have been installed and verified\nVPN status: On\n")
        remote_info = iter([(0, fresh), (0, result_info)])

        @contextmanager
        def connection(*args):
            yield ssh, 0, fresh

        def run(ssh_arg, command, **kwargs):
            commands.append(command)
            if command.startswith("rpm -qp"):
                return 0, "vipnetclient-gui_gost 5.0.0-7877 x86_64"
            if command == "vipnetclient --version":
                return 0, "5.0.0-7877"
            if command == "LC_ALL=C vipnetclient info":
                return next(remote_info)
            if command == "vipnetclient deletekeys --skip-accept":
                return 0, ""
            self.fail("Unexpected command: " + command)

        nodes = {"AABB0001": {"type": "server*", "name": "Test gateway", "access_ip": "192.0.2.1"}}
        with patch.object(fleet, "connect_for_update", connection), \
             patch.object(fleet, "run", side_effect=run), \
             patch.object(fleet, "read_vipnet_nodes", return_value=nodes), \
             patch.object(fleet, "check_su_root", return_value=(root_ok, "su failed")), \
             patch.object(fleet, "stage_files", return_value=["/tmp/vipnet-fleet.ABCDEFGH/test.rpm", "/tmp/vipnet-fleet.ABCDEFGH/test.dst"]) as stage, \
             patch.object(fleet, "run_tty", side_effect=tty_results) as tty, \
             patch.object(fleet, "install_dst_with_o0_retry", return_value=install_result) as install, \
             patch.object(fleet, "check_service", return_value=True), \
             patch.object(fleet, "cleanup_staged_files") as cleanup, \
             redirect_stdout(StringIO()):
            result, reason = fleet.update_one(item, "", "", "0123456789ABCD", Path("test.rpm"), self.mapping)
        return result, reason, item, commands, tty.call_args_list, stage, install, cleanup

    def test_successful_update_apt_flow(self):
        result, _, item, commands, tty, stage, install, cleanup = self.simulate_update([(0, ""), (0, "")])
        self.assertIs(result, True)
        self.assertTrue(item["keys_fully_verified"])
        self.assertEqual(item["new_keys_issued_on"], "2025-01-02")
        self.assertIn("apt-get -s install", tty[0].args[1])
        self.assertIn("apt-get install -y", tty[1].args[1])
        self.assertEqual(commands.count("vipnetclient deletekeys --skip-accept"), 1)
        stage.assert_called_once()
        install.assert_called_once()
        cleanup.assert_called_once()

    def test_successful_update_rpm_fallback_flow(self):
        result, _, _, commands, tty, _, install, _ = self.simulate_update([(1, "unmet dependencies"), (0, ""), (0, "")])
        self.assertIs(result, True)
        self.assertIn("rpm -Uvh --test", tty[1].args[1])
        self.assertIn("rpm -Uvh ", tty[2].args[1])
        self.assertNotIn("--nodeps", tty[2].args[1])
        self.assertEqual(commands.count("vipnetclient deletekeys --skip-accept"), 1)
        install.assert_called_once()

    def test_update_dependency_failure_never_deletes_keys(self):
        result, _, item, commands, _, _, install, _ = self.simulate_update([(1, "unmet dependencies"), (1, "failed dependencies")])
        self.assertIsNone(result)
        self.assertFalse(item.get("keys_deletion_started"))
        self.assertNotIn("vipnetclient deletekeys --skip-accept", commands)
        install.assert_not_called()

    def test_update_root_failure_never_stages_or_deletes(self):
        result, _, item, commands, _, stage, install, _ = self.simulate_update([], root_ok=False)
        self.assertEqual(result, "root-auth")
        self.assertFalse(item.get("keys_deletion_started"))
        stage.assert_not_called()
        install.assert_not_called()

    def test_update_install_failure_remains_critical(self):
        result, _, item, _, _, _, _, cleanup = self.simulate_update([(0, ""), (0, "")], install_result=(1, "Wrong password", False))
        self.assertIs(result, False)
        self.assertTrue(item["keys_deletion_started"])
        self.assertFalse(item.get("keys_install_command_ok"))
        cleanup.assert_not_called()

    def test_update_requires_valid_final_host_id(self):
        final = info("2025-01-02", host_id="") + "Keys have been installed and verified\nVPN status: On\n"
        result, _, item, _, _, _, _, cleanup = self.simulate_update([(0, ""), (0, "")], installed_info=final)
        self.assertIs(result, False)
        self.assertTrue(item["keys_install_command_ok"])
        self.assertFalse(item.get("keys_fully_verified"))
        cleanup.assert_not_called()

    def simulate_single_dst(self, mode, before_rc, before, confirm="да", install_result=(0, "", False)):
        ssh = Mock()
        ssh_context = MagicMock()
        ssh_context.__enter__.return_value = ssh
        ssh_context.__exit__.return_value = False
        creds = {"123": {"password": "0123456789ABCD", "source_pdf": "example", "review_status": "ПРОВЕРЕНО"}}
        final = info("2025-01-02") + "Keys have been installed and verified\nVPN status: On\n"
        outputs = iter([(before_rc, before), (before_rc, before), (0, final)] if mode == "6" else [(before_rc, before), (0, final)])
        commands = []

        def run(ssh_arg, command, **kwargs):
            commands.append(command)
            if command == "hostname":
                return 0, "test-host"
            if "--version" in command:
                return 0, "5.0.0-7877"
            if "vipnetclient info" in command:
                return next(outputs)
            if "deletekeys" in command:
                return 0, ""
            self.fail("Unexpected command: " + command)

        handler = fleet.manual_assign_dst_mode if mode == "6" else fleet.repair_dst_mode
        with patch("builtins.input", side_effect=["192.168.56.2", "123", confirm]), \
             patch.object(fleet.getpass, "getpass", return_value=""), \
             patch.object(fleet, "connect", return_value=ssh_context), \
             patch.object(fleet, "ssh_fingerprint", return_value="SHA256:test"), \
             patch.object(fleet, "run", side_effect=run), \
             patch.object(fleet, "stage_files", return_value=["/tmp/vipnet-fleet.ABCDEFGH/test.dst"]) as stage, \
             patch.object(fleet, "install_dst_with_o0_retry", return_value=install_result) as install, \
             patch.object(fleet, "verify_control_node", return_value=(True, "Test gateway")), \
             patch.object(fleet, "read_vipnet_nodes", return_value={}), \
             patch.object(fleet, "check_service", return_value=True), \
             patch.object(fleet, "cleanup_staged_files") as cleanup, \
             patch.object(fleet, "export_report") as report, \
             patch.object(fleet, "last_report_matches_for_client", return_value=[]), \
             redirect_stdout(StringIO()):
            handler(self.mapping, creds)
        row = report.call_args.args[0][0] if report.called else {}
        return row, commands, stage, install, cleanup

    def test_repair_empty_fields_installs_without_delete_or_rpm(self):
        row, commands, stage, install, cleanup = self.simulate_single_dst("3", 0, "Host name:\nHost ID:\nVPN status: Off\n")
        self.assertEqual(row["outcome"], "ВОССТАНОВЛЕНО")
        self.assertEqual(row["new_keys_issued_on"], "2025-01-02")
        self.assertFalse(row["keys_issued_on"])
        self.assertFalse(any("deletekeys" in c or "rpm" in c for c in commands))
        stage.assert_called_once()
        install.assert_called_once()
        cleanup.assert_called_once()

    def test_repair_existing_keys_or_failed_info_is_read_only(self):
        for rc, before in ((0, info()), (1, "Command failed"), (0, "")):
            with self.subTest(rc=rc):
                row, commands, stage, install, _ = self.simulate_single_dst("3", rc, before)
                self.assertIn("ПРЕРВАНО", row["status"])
                stage.assert_not_called()
                install.assert_not_called()

    def test_manual_assign_replaces_mismatched_client_even_if_current(self):
        before = info("2025-01-02", node="EXAMPLE_Client_124") + "Keys have been installed and verified\nVPN status: On\n"
        row, commands, stage, install, cleanup = self.simulate_single_dst("6", 0, before)
        self.assertEqual(row["outcome"], "НАЗНАЧЕНО")
        self.assertEqual(row["previous_client_id"], "124")
        self.assertEqual(row["client_id"], "123")
        self.assertEqual(sum("deletekeys" in c for c in commands), 1)
        self.assertFalse(any("rpm" in c for c in commands))
        stage.assert_called_once()
        install.assert_called_once()
        cleanup.assert_called_once()

    def test_manual_assign_decline_does_not_stage(self):
        before = info() + "Keys have been installed and verified\nVPN status: On\n"
        row, commands, stage, install, _ = self.simulate_single_dst("6", 0, before, confirm="нет")
        self.assertEqual(row["outcome"], "НЕ ЗАПУЩЕНО")
        stage.assert_not_called()
        install.assert_not_called()
        self.assertFalse(any("deletekeys" in c for c in commands))

    def test_bulk_update_continues_and_checkpoint_excludes_critical_on_retry(self):
        second = dict(self.item, ip="192.168.56.3", client_id="124", host_id="AABBCCEE",
                      node="EXAMPLE_Client_124", info=info(node="EXAMPLE_Client_124", host_id="AABBCCEE"))
        rows = [dict(item, status="OK", service_before_status="", name_changed=False, dst="test.dst",
                     ssh_fingerprint="", outcome="") for item in (self.item, second)]
        credentials = {number: {"password": "0123456789ABCD", "review_status": "ПРОВЕРЕНО"} for number in ("123", "124")}

        def update(item, *args):
            if item["client_id"] == "123":
                item["keys_deletion_started"] = True
                return False, "Synthetic install failure"
            return True, "Synthetic success"

        with patch("sys.argv", ["vipnet_fleet.py", "--config", str(self.config_path)]), \
             patch.object(fleet.os, "geteuid", return_value=1000), \
             patch("builtins.input", side_effect=["2", "да"]), \
             patch.object(fleet.getpass, "getpass", return_value=""), \
             patch.object(fleet, "find_files", return_value=(self.mapping, Path("test.rpm"))), \
             patch.object(fleet, "load_passwords", return_value=(credentials, None)), \
             patch.object(fleet, "scan_networks", return_value=[r["ip"] for r in rows]), \
             patch.object(fleet, "inspect", side_effect=rows), \
             patch.object(fleet, "update_one", side_effect=update) as update_mock, \
             patch.object(fleet.Path, "cwd", return_value=self.base), redirect_stdout(StringIO()):
            fleet.main()
            self.assertEqual(update_mock.call_count, 2)
            with (self.base / "vipnet_fleet_progress_latest.csv").open(encoding="utf-8-sig") as file:
                self.assertEqual([r["outcome"] for r in csv.DictReader(file, delimiter=";")],
                                 ["КЛЮЧИ НЕ УСТАНОВЛЕНЫ", "ОБНОВЛЕНО"])
            with self.assertRaisesRegex(SystemExit, "нет ошибок"):
                fleet.choose_hosts("5")


    def test_service_ping_success_is_saved(self):
        with patch.object(fleet, "run", side_effect=[(0, "192.0.2.10 STREAM test\n"),
                                                      (0, "rtt min/avg/max/mdev = 1.0/2.5/4.0/1.5 ms\n")]):
            item = {}
            self.assertTrue(fleet.check_service(None, item, "before"))
            self.assertEqual(item["service_before_ip"], "192.0.2.10")
            self.assertEqual(item["service_before_rtt_ms"], "2.5")
            self.assertEqual(item["service_before_status"], "ОТВЕЧАЕТ")

    def test_audit_checks_control_node_even_on_old_keys(self):
        ssh = MagicMock()
        outputs = [(0, "test-host\nOS=altlinux 9\nx86_64\n/usr/bin/vipnetclient\n"), (0, info())]
        with patch.object(fleet, "connect", return_value=ssh), \
             patch.object(fleet, "ssh_fingerprint", return_value="SHA256:test"), \
             patch.object(fleet, "run", side_effect=outputs), \
             patch.object(fleet, "check_service", return_value=True), \
             patch.object(fleet, "verify_control_node", return_value=(False, "missing")) as verify:
            result = fleet.inspect(self.item["ip"], "", self.mapping, audit=True)
            self.assertEqual(result["status"], "OK")
            verify.assert_called_once()

    def test_staged_file_requires_matching_checksum_and_private_permissions(self):
        remote = "/tmp/vipnet-fleet.ABCDEFGH"
        local = self.mapping["123"]
        ssh = Mock()
        sftp = ssh.open_sftp.return_value
        sftp.stat.return_value.st_mode = 0o40700
        digest = fleet.sha256_file(local)
        with patch.object(fleet, "run", side_effect=[(0, remote), (0, digest + "  " + local.name)]):
            self.assertEqual(fleet.stage_files(ssh, local), [remote + "/" + local.name])
        sftp.chmod.assert_called_once_with(remote + "/" + local.name, 0o600)
        with patch.object(fleet, "run", side_effect=[(0, remote), (0, "0" * 64)]):
            with self.assertRaisesRegex(RuntimeError, "SHA256"):
                fleet.stage_files(ssh, local)

    def test_interrupted_bulk_writes_critical_report(self):
        item = dict(self.item, status="OK", service_before_status="", name_changed=False,
                    dst="test.dst", ssh_fingerprint="", outcome="")
        creds = {"123": {"password": "0123456789ABCD", "review_status": "ПРОВЕРЕНО"}}

        def interrupt(row, *args):
            row["keys_deletion_started"] = True
            raise KeyboardInterrupt

        with patch("sys.argv", ["vipnet_fleet.py", "--config", str(self.config_path)]), \
             patch.object(fleet.os, "geteuid", return_value=1000), \
             patch("builtins.input", side_effect=["2", "да"]), \
             patch.object(fleet.getpass, "getpass", return_value=""), \
             patch.object(fleet, "find_files", return_value=(self.mapping, Path("test.rpm"))), \
             patch.object(fleet, "load_passwords", return_value=(creds, None)), \
             patch.object(fleet, "scan_networks", return_value=[item["ip"]]), \
             patch.object(fleet, "inspect", return_value=item), \
             patch.object(fleet, "update_one", side_effect=interrupt), \
             patch.object(fleet.Path, "cwd", return_value=self.base), redirect_stdout(StringIO()):
            with self.assertRaises(KeyboardInterrupt):
                fleet.main()
            with (self.base / "vipnet_fleet_progress_latest.csv").open(encoding="utf-8-sig") as file:
                self.assertEqual(next(csv.DictReader(file, delimiter=";"))["outcome"], "КЛЮЧИ НЕ УСТАНОВЛЕНЫ")
            with self.assertRaisesRegex(SystemExit, "нет ошибок"):
                fleet.choose_hosts("5")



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
        self.assertEqual(passwords.read_text(), "client_id;password\n")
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
