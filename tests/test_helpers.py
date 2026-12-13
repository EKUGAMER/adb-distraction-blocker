import unittest
import json
import tempfile
from pathlib import Path
from unittest import mock

import adb_dashboard

from adb_dashboard import (
    create_password_record,
    is_valid_package_name,
    normalize_package_ids,
    normalize_dns_snapshot,
    parse_adb_devices,
    parse_dns_snapshot,
    parse_package_list,
    prepare_hosts_file_contents,
    run_windows_dns_operation,
    sha256,
    verify_password,
)


class PasswordTests(unittest.TestCase):
    def test_password_record_verifies_only_matching_password(self):
        record = create_password_record("correct horse battery")

        self.assertTrue(verify_password("correct horse battery", record))
        self.assertFalse(verify_password("different password", record))
        self.assertEqual(record["password_algorithm"], "pbkdf2_sha256")
        self.assertNotEqual(record["password_hash"], sha256("correct horse battery"))

    def test_legacy_sha256_password_remains_valid_for_migration(self):
        legacy_record = {"password_hash": sha256("legacy password")}

        self.assertTrue(verify_password("legacy password", legacy_record))
        self.assertFalse(verify_password("wrong password", legacy_record))

    def test_malformed_password_record_fails_closed(self):
        record = {
            "password_algorithm": "pbkdf2_sha256",
            "password_iterations": 600_000,
            "password_salt": "not-hex",
            "password_hash": "0" * 64,
        }

        self.assertFalse(verify_password("some password", record))


class AdbDeviceParsingTests(unittest.TestCase):
    def test_accepts_single_authorized_device(self):
        connected, result = parse_adb_devices(
            "List of devices attached\nABC123\tdevice\n"
        )

        self.assertTrue(connected)
        self.assertEqual(result, "ABC123")

    def test_rejects_multiple_devices_instead_of_choosing_one(self):
        connected, message = parse_adb_devices(
            "List of devices attached\nABC123\tdevice\nemulator-5554\tdevice\n"
        )

        self.assertFalse(connected)
        self.assertIn("Multiple devices", message)

    def test_reports_unauthorized_device(self):
        connected, message = parse_adb_devices(
            "List of devices attached\nABC123\tunauthorized\n"
        )

        self.assertFalse(connected)
        self.assertIn("unauthorized", message)

    def test_reports_when_no_device_is_connected(self):
        connected, message = parse_adb_devices("List of devices attached\n\n")

        self.assertFalse(connected)
        self.assertEqual(message, "No device connected")


class AndroidPackageTests(unittest.TestCase):
    def test_package_list_parser_ignores_non_package_output(self):
        packages = parse_package_list(
            "package:com.example.app\n"
            "warning: partial results\n"
            "package:com.example.browser\n"
        )

        self.assertEqual(packages, {"com.example.app", "com.example.browser"})

    def test_custom_package_ids_must_be_valid_android_identifiers(self):
        self.assertTrue(is_valid_package_name("com.example.app"))
        self.assertFalse(is_valid_package_name("https://example.com"))
        self.assertFalse(is_valid_package_name("com.example.app;command"))
        self.assertFalse(is_valid_package_name("com"))

    def test_normalize_package_ids_filters_invalid_and_duplicate_values(self):
        packages = normalize_package_ids(
            ["com.example.app", "com.example.app", "not a package"],
            allowed={"com.example.app", "com.example.other"},
        )

        self.assertEqual(packages, ["com.example.app"])


class DnsSnapshotTests(unittest.TestCase):
    def setUp(self):
        self.snapshot = [
            {
                "interface_guid": "12345678-1234-5678-1234-567812345678",
                "interface_index": 12,
                "interface_alias": "Wi-Fi",
                "address_family": "IPv4",
                "dns_source": "dhcp",
                "server_addresses": ["192.0.2.1"],
            },
            {
                "interface_guid": "12345678-1234-5678-1234-567812345678",
                "interface_index": 12,
                "interface_alias": "Wi-Fi",
                "address_family": "IPv6",
                "dns_source": "static",
                "server_addresses": ["2001:db8::1"],
            },
        ]

    def test_parse_dns_snapshot_validates_and_normalizes_addresses(self):
        snapshot = parse_dns_snapshot(json.dumps(self.snapshot))

        self.assertEqual(snapshot[0]["server_addresses"], ["192.0.2.1"])
        self.assertEqual(snapshot[1]["server_addresses"], ["2001:db8::1"])

    def test_rejects_dns_address_family_mismatch(self):
        self.snapshot[0]["server_addresses"] = ["2001:db8::1"]

        with self.assertRaisesRegex(ValueError, "family mismatch"):
            normalize_dns_snapshot(self.snapshot)

    def test_rejects_duplicate_adapter_family_records(self):
        self.snapshot.append(dict(self.snapshot[0]))

        with self.assertRaisesRegex(ValueError, "invalid settings"):
            normalize_dns_snapshot(self.snapshot)

    def test_rejects_malformed_saved_snapshot(self):
        with self.assertRaisesRegex(ValueError, "restore point"):
            normalize_dns_snapshot(
                [
                    {
                        "interface_guid": "not-a-guid",
                        "interface_index": 1,
                        "interface_alias": "Wi-Fi",
                        "address_family": "IPv4",
                        "dns_source": "dhcp",
                        "server_addresses": [],
                    }
                ]
            )


class HostsFileTests(unittest.TestCase):
    def test_adds_exact_ipv4_and_ipv6_blocks_and_restores_only_managed_lines(self):
        original = b"# user entry\r\n127.0.0.1 localhost\r\n"

        filtered = prepare_hosts_file_contents(original, "filter")

        self.assertTrue(filtered.startswith(original))
        for domain in adb_dashboard.WEB_SAFETY_BLOCKED_DOMAINS:
            encoded_domain = domain.encode("ascii")
            self.assertIn(b"0.0.0.0 " + encoded_domain, filtered)
            self.assertIn(b":: " + encoded_domain, filtered)
        self.assertEqual(prepare_hosts_file_contents(filtered, "filter"), filtered)

        with_user_edit = filtered + b"# user edit outside managed block\r\n"
        restored = prepare_hosts_file_contents(with_user_edit, "restore")
        self.assertEqual(restored, original + b"# user edit outside managed block\r\n")

    def test_rejects_existing_host_mappings_and_malformed_managed_block(self):
        with self.assertRaisesRegex(ValueError, "custom entry"):
            prepare_hosts_file_contents(b"0.0.0.0 seegore.com\r\n", "filter")

        with self.assertRaisesRegex(ValueError, "malformed"):
            prepare_hosts_file_contents(
                adb_dashboard.HOSTS_BLOCK_START + b"\r\n",
                "restore",
            )

    def test_preserves_hosts_file_without_a_final_newline(self):
        original = b"127.0.0.1 localhost"
        filtered = prepare_hosts_file_contents(original, "filter")

        self.assertEqual(
            prepare_hosts_file_contents(filtered, "restore"),
            original,
        )

    def test_filter_failure_rolls_back_hosts_file(self):
        snapshot = [
            {
                "interface_guid": "12345678-1234-5678-1234-567812345678",
                "interface_index": 12,
                "interface_alias": "Wi-Fi",
                "address_family": "IPv4",
                "dns_source": "dhcp",
                "server_addresses": [],
            },
            {
                "interface_guid": "12345678-1234-5678-1234-567812345678",
                "interface_index": 12,
                "interface_alias": "Wi-Fi",
                "address_family": "IPv6",
                "dns_source": "dhcp",
                "server_addresses": [],
            },
        ]
        original = b"# user-managed hosts file\r\n"

        with tempfile.TemporaryDirectory() as temporary_directory:
            hosts_file = Path(temporary_directory) / "hosts"
            hosts_file.write_bytes(original)
            with (
                mock.patch.object(adb_dashboard, "HOSTS_FILE", hosts_file),
                mock.patch.object(adb_dashboard, "_flush_windows_dns_cache") as flush,
                mock.patch.object(
                    adb_dashboard,
                    "run_powershell",
                    side_effect=RuntimeError("simulated DNS failure"),
                ),
            ):
                with self.assertRaisesRegex(RuntimeError, "simulated DNS failure"):
                    run_windows_dns_operation(snapshot, "filter")

            self.assertEqual(hosts_file.read_bytes(), original)
            self.assertEqual(flush.call_count, 2)


class WindowsDnsOperationTests(unittest.TestCase):
    def setUp(self):
        self.snapshot = [
            {
                "interface_guid": "12345678-1234-5678-1234-567812345678",
                "interface_index": 12,
                "interface_alias": "Wi-Fi",
                "address_family": "IPv4",
                "dns_source": "dhcp",
                "server_addresses": [],
            },
            {
                "interface_guid": "12345678-1234-5678-1234-567812345678",
                "interface_index": 12,
                "interface_alias": "Wi-Fi",
                "address_family": "IPv6",
                "dns_source": "dhcp",
                "server_addresses": [],
            },
        ]

    def test_filter_applies_hosts_block_and_dns_settings(self):
        original = b"# existing hosts settings\r\n"

        with tempfile.TemporaryDirectory() as temporary_directory:
            hosts_file = Path(temporary_directory) / "hosts"
            hosts_file.write_bytes(original)
            with (
                mock.patch.object(adb_dashboard, "HOSTS_FILE", hosts_file),
                mock.patch.object(adb_dashboard, "_flush_windows_dns_cache"),
                mock.patch.object(adb_dashboard, "run_powershell") as powershell,
            ):
                run_windows_dns_operation(self.snapshot, "filter")

            self.assertIn(
                adb_dashboard.HOSTS_BLOCK_START,
                hosts_file.read_bytes(),
            )
            request = json.loads(powershell.call_args.args[1])
            self.assertEqual(request["operation"], "filter")

    def test_restore_removes_hosts_block_after_restoring_dns(self):
        original = b"# existing hosts settings\r\n"
        active = prepare_hosts_file_contents(original, "filter")

        with tempfile.TemporaryDirectory() as temporary_directory:
            hosts_file = Path(temporary_directory) / "hosts"
            hosts_file.write_bytes(active)
            with (
                mock.patch.object(adb_dashboard, "HOSTS_FILE", hosts_file),
                mock.patch.object(adb_dashboard, "_flush_windows_dns_cache"),
                mock.patch.object(adb_dashboard, "run_powershell") as powershell,
            ):
                run_windows_dns_operation(self.snapshot, "restore")

            self.assertEqual(hosts_file.read_bytes(), original)
            request = json.loads(powershell.call_args.args[1])
            self.assertEqual(request["operation"], "restore")

    def test_failed_hosts_restore_reapplies_dns_filter(self):
        malformed_hosts = adb_dashboard.HOSTS_BLOCK_START + b"\r\n"

        with tempfile.TemporaryDirectory() as temporary_directory:
            hosts_file = Path(temporary_directory) / "hosts"
            hosts_file.write_bytes(malformed_hosts)
            with (
                mock.patch.object(adb_dashboard, "HOSTS_FILE", hosts_file),
                mock.patch.object(adb_dashboard, "run_powershell") as powershell,
            ):
                with self.assertRaisesRegex(RuntimeError, "DNS was reapplied"):
                    run_windows_dns_operation(self.snapshot, "restore")

            self.assertEqual(hosts_file.read_bytes(), malformed_hosts)
            self.assertEqual(powershell.call_count, 2)
            self.assertEqual(
                json.loads(powershell.call_args_list[0].args[1])["operation"],
                "restore",
            )
            self.assertEqual(
                json.loads(powershell.call_args_list[1].args[1])["operation"],
                "filter",
            )


if __name__ == "__main__":
    unittest.main()
