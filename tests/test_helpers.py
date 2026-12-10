import unittest

from adb_dashboard import (
    create_password_record,
    parse_adb_devices,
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


if __name__ == "__main__":
    unittest.main()
