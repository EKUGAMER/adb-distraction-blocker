import unittest
import json

from adb_dashboard import (
    create_password_record,
    is_valid_package_name,
    normalize_package_ids,
    normalize_dns_snapshot,
    parse_adb_devices,
    parse_dns_snapshot,
    parse_package_list,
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


if __name__ == "__main__":
    unittest.main()
