import os
import subprocess
import unittest

from ipseckey_rr_check.cli import check_bytes


class CheckTests(unittest.TestCase):
    def verdicts(self, lines, expected):
        for line in lines:
            with self.subTest(line=line):
                data = line.encode('utf-8') if isinstance(line, str) else line
                self.assertEqual(check_bytes(data), expected)

    def good(self, *lines):
        self.verdicts(lines, (0, []))

    def bad(self, code, *lines):
        self.verdicts(lines, (1, ['error ' + code]))

    def command(self, *args, module='ipseckey_rr_check'):
        result = subprocess.run(['python3', '-B', '-m', module, *args], capture_output=True)
        return result.returncode, result.stdout, result.stderr

    def test_clean_with_and_without_prefix(self):
        self.good('IPSECKEY 10 1 2 192.0.2.38 AA==\n', '10 0 0 .')
        self.bad('bad-precedence', 'IPSECKEY IPSECKEY 10 0 0 .')

    def test_clean_leading_zeros_and_max(self):
        self.good('ipseckey 010 000 004 .', '255 0 0 .')

    def test_clean_ipv4_decimal_leading_zeros(self):
        self.good('10 1 2 192.0.2.010', '10 1 2 192.000.002.001')

    def test_clean_ipv6_forms(self):
        self.good(*['10 2 2 ' + x for x in ['::', '::1', '2001:DB8::8:800:200C:417A', '::FFFF:192.0.2.38', '0:0:0:0:0:0:192.0.2.38', '::192.0.2.010', '2001:db8::192.0.2.1', '1:2:3:4:5:6:7:8']])

    def test_clean_name_and_long_name(self):
        self.good('10 3 2 gate.example.', '10 3 2 Gate.Example.', '10 3 2 ' + 'a' * 63 + '.example.', '10 3 2 ' + '.'.join(['a' * 63] * 20) + '.')

    def test_clean_optional_key_and_split_key(self):
        self.good('10 0 1 .', '10 1 2 192.0.2.1', '10 2 3 ::1', '10 3 4 gate.example.', '10 1 1 192.0.2.1 AA==', '10 1 2 192.0.2.1 AA ==', '10 1 2 192.0.2.1 AAAA')

    def test_clean_tabs_crlf_spaces_and_no_newline(self):
        self.good('10\t0\t0\t.\r\n', '10 0 0 .', '  10  0 0 .  \n')

    def test_usage_missing_extra_and_dash_h(self):
        self.assertEqual(self.command(), (2, b'', b'usage\n'))
        self.assertEqual(self.command('a', 'b'), (2, b'', b'usage\n'))
        self.assertEqual(self.command('-h'), (2, b'', b'unreadable\n'))

    def test_unreadable_missing_and_directory(self):
        for path in ('missing-file', '.'):
            self.assertEqual(self.command(path), (2, b'', b'unreadable\n'))

    def test_too_long_beats_nul(self):
        self.bad('bad-shape', b'A' * 4096)
        self.bad('too-long', b'A' * 4097, b'\0' + b'A' * 4096)

    def test_bad_encoding_nul_and_non_utf8(self):
        self.bad('bad-encoding', b'\0', b'\xff')

    def test_bad_shape_lines_bom_parens_and_short(self):
        self.bad('bad-shape', '', '\n', 'IPSECKEY', '10 0 0', '10 0 0 .\n\n', '10 0 0 .\r', '\ufeff10 0 0 .', '10 1 2 192.0.2.1 AA==(', '( 10 0 0 .')

    def test_bad_precedence_wins(self):
        self.bad('bad-precedence', 'no 1 2 192.0.2.1 ----', '256 0 0 .', '0255 0 0 .', '+10 0 0 .', '1_0 0 0 .', '10\ufeff 0 0 .', '١٠ 0 0 .')

    def test_bad_gateway_type(self):
        self.bad('bad-gateway-type', '10 4 2 .', '10 255 2 .', '10 256 2 .', '10 0004 0 .', '10 4 2 192.0.2.1')

    def test_bad_algorithm(self):
        self.bad('bad-algorithm', '10 1 5 192.0.2.1 AA==', '10 1 5 not-an-address', '10 0 255 .', '10 0 005 .', '10 0 rsa .')
        self.good('10 3 004 gate.example.')

    def test_bad_gateway_type0_and_ipv4(self):
        self.bad('bad-gateway', *['10 ' + x for x in ['0 0 192.0.2.1', '0 0 ..', '1 0 .', '1 0 192.0.2', '1 0 192.0.2.256', '1 0 192.0.2.1.', '1 0 192.0..1']])

    def test_bad_gateway_ipv6(self):
        self.bad('bad-gateway', *['10 2 0 ' + x for x in ['192.0.2.1', '1:2:3:4:5:6:7', '1:2:3:4:5:6:7:8::', '1::2::3', ':::', 'fe80::1%eth0', '2001:db8::/32', '12345::1', '::192.0.2.256', '1:2:3:4:5:6:7:192.0.2.1']])

    def test_bad_gateway_name(self):
        self.bad('bad-gateway', *['10 3 0 ' + x for x in ['gate.example', '.', '3gate.example.', '-gate.example.', 'gate-.example.', 'ga_te.example.', 'gate..example.', 'a' * 64 + '.', '*.example.', 'gate\\.example.']])

    def test_bad_key_algorithm_zero_and_alphabet(self):
        self.bad('bad-key', '10 0 0 . AA==', '10 0 0 . x', '10 1 2 192.0.2.1 AA--', '10 1 2 192.0.2.1 AA_=')

    def test_bad_key_padding_unused_and_comment(self):
        self.bad('bad-key', *['10 1 2 192.0.2.1 ' + x for x in ['AA', 'A===', 'AA==AA==', 'AB==', 'AA== ; comment', 'AAB=']])

    def test_vertical_tab_is_not_a_separator(self):
        self.bad('bad-gateway', '10 0 0 .\v')
        self.bad('bad-shape', '10\v0 0 .')

    def test_commands_match_on_samples(self):
        for path, expected in [('samples/clean.txt', (0, b'', b'')), ('samples/failing.txt', (1, b'error bad-algorithm\n', b''))]:
            script = subprocess.run(['python3', '-B', '-c', 'import sys; from ipseckey_rr_check.cli import main; sys.exit(main())', path], capture_output=True)
            self.assertEqual((script.returncode, script.stdout, script.stderr), expected)
            self.assertEqual(self.command(path), expected)
            self.assertEqual(self.command(path, module='ipseckey_rr_check.cli'), expected)
            with open(path, 'rb') as sample:
                code, lines = check_bytes(sample.read())
            self.assertEqual((code, ''.join(line + '\n' for line in lines).encode(), b''), expected)


if __name__ == '__main__':
    unittest.main()
