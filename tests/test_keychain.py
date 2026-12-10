import subprocess
import unittest
from unittest import mock

from fortivpn import keychain

META = ('keychain: "/Users/x/Library/Keychains/login.keychain-db"\n'
        'attributes:\n    "acct"<blob>="jperez001"\n    "svce"<blob>="ehuvpn: vpn2.ehu.eus"\n')


def cp(rc, out=""):
    return subprocess.CompletedProcess([], rc, out, "")


class Lookup(unittest.TestCase):
    def test_reads_account_then_password(self):
        calls = []

        def fake(args):
            calls.append(args)
            return cp(0, "s3cr3t\n") if "-w" in args else cp(0, META)
        with mock.patch.object(keychain, "_run", fake):
            self.assertEqual(keychain.lookup("vpn2.ehu.eus"), ("jperez001", "s3cr3t"))
        self.assertEqual(calls[1][-3:], ["-a", "jperez001", "-w"])

    def test_missing_item(self):
        with mock.patch.object(keychain, "_run", lambda a: cp(44)):
            self.assertIsNone(keychain.lookup("vpn2.ehu.eus"))
            self.assertIsNone(keychain.lookup("vpn2.ehu.eus", "jperez001"))


class AsUser(unittest.TestCase):
    def test_root_via_sudo_runs_as_real_user(self):
        with mock.patch("os.geteuid", return_value=0), \
             mock.patch.dict("os.environ", {"SUDO_UID": "501", "SUDO_USER": "ana"}):
            self.assertEqual(keychain._as_user(["security", "x"]),
                             ["launchctl", "asuser", "501", "sudo", "-u", "ana", "-H",
                              "security", "x"])

    def test_normal_user_unchanged(self):
        with mock.patch("os.geteuid", return_value=501):
            self.assertEqual(keychain._as_user(["security"]), ["security"])


if __name__ == "__main__":
    unittest.main()
