import os
import tempfile
import unittest

from fortivpn import keychain, totp

RFC_SECRET = b"12345678901234567890"


class Rfc6238(unittest.TestCase):
    def test_vectors_sha1_8_digits(self):
        g = totp.TOTP(RFC_SECRET, digits=8)
        for t, code in [(59, "94287082"), (1111111109, "07081804"),
                        (1234567890, "89005924"), (2000000000, "69279037")]:
            self.assertEqual(g.at(t), code)

    def test_vector_sha256(self):
        g = totp.TOTP(b"12345678901234567890123456789012", digits=8, algorithm="sha256")
        self.assertEqual(g.at(59), "46119246")

    def test_waits_if_about_to_expire(self):
        g = totp.TOTP(RFC_SECRET)
        clock = iter([58.5, 60.2])
        slept = []
        code = g.now(sleep=slept.append, clock=lambda: next(clock))
        self.assertAlmostEqual(slept[0], 1.7)
        self.assertEqual(code, g.at(60.2))


class Parse(unittest.TestCase):
    B32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"      # base32 de RFC_SECRET

    def test_uri(self):
        g = totp.parse(f"otpauth://totp/loginsso.ehu.es:usuario01?secret={self.B32}"
                       "&issuer=loginsso.ehu.es&algorithm=SHA1&digits=6&period=30")
        self.assertEqual((g.secret, g.digits, g.period), (RFC_SECRET, 6, 30))

    def test_bare_secret_lowercase_spaces_no_padding(self):
        self.assertEqual(totp.parse("gezd gnbv gy3t qojq gezd gnbv gy3t qojq").secret, RFC_SECRET)

    def test_rejects_hotp(self):
        with self.assertRaises(ValueError):
            totp.parse(f"otpauth://hotp/x?secret={self.B32}&counter=1")


class Export(unittest.TestCase):
    def write(self, text):
        fd, path = tempfile.mkstemp(suffix=".csv")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        self.addCleanup(os.remove, path)
        return path

    def test_apple_columns(self):
        p = self.write('Title,URL,Username,Password,Notes,OTPAuth\n'
                       'gmail,https://mail.google.com,a@b,zzz,,\n'
                       'loginsso.ehu.es (usuario01),https://loginsso.ehu.es/,usuario01,"p,""x",,'
                       'otpauth://totp/x?secret=ABC\n')
        self.assertEqual(keychain.find_in_export(p),
                         ("usuario01", 'p,"x', "otpauth://totp/x?secret=ABC"))

    def test_without_otp_and_missing(self):
        p = self.write("Title,URL,Username,Password\nloginsso.ehu.es,https://loginsso.ehu.es,u,p\n")
        self.assertEqual(keychain.find_in_export(p), ("u", "p", None))
        with self.assertRaises(LookupError):
            keychain.find_in_export(p, "otro.sitio")

    def test_quote_for_security_i(self):
        self.assertEqual(keychain._quote('a"b\\c'), '"a\\"b\\\\c"')


if __name__ == "__main__":
    unittest.main()
