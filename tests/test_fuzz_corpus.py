"""Start corpus of the fuzz targets (#153)."""
import json
from pathlib import Path
import tempfile
import unittest

import script_path  # noqa: F401
import fuzz_corpus


class FuzzCorpusTest(unittest.TestCase):
    def test_corpus_contains_seeds_and_variants_of_both_targets(self):
        with tempfile.TemporaryDirectory() as tmp:
            count = fuzz_corpus.write_corpus(Path(tmp))
            files = {p.relative_to(tmp).as_posix(): p.read_bytes() for p in Path(tmp).rglob('*') if p.is_file()}
        self.assertEqual(len(files), count, 'a file was overwritten')
        self.assertEqual(files['keyfile_parse/age-valid'],
                         (fuzz_corpus.SEEDS / 'keyfile_parse/age.json').read_bytes())
        for name in ('cert-sq', 'message-pqkeep', 'signature-sq'):
            data = files[f'pgp_filter/{name}-valid']
            self.assertTrue(data[0] & 0x80, 'binary OpenPGP data')
            self.assertEqual(files[f'pgp_filter/{name}-cut-{len(data) - 1}'], data[:-1])

    def test_every_change_alters_exactly_one_field_or_keeps_the_valid_value(self):
        valid = (fuzz_corpus.SEEDS / 'keyfile_parse/age.json').read_bytes()
        variants = dict(fuzz_corpus.container_variants(valid))
        for number, (path, name, value) in enumerate(fuzz_corpus.CHANGES):
            changed, expected = json.loads(variants[f'field-{number}']), json.loads(valid)
            part = expected
            for step in path:
                part = part[step]
            part[name] = value
            self.assertEqual(changed, expected)

    def test_armor_round_trip_and_last_packet(self):
        long = b'\xd2\xff' + (9000).to_bytes(4, 'big') + bytes(9000)
        middle = b'\xc1\xc0\x01' + bytes(193)
        data = b'\xc1\x03abc' + middle + long
        self.assertEqual(fuzz_corpus.dearmored(fuzz_corpus.armored('message', data)), data)
        self.assertEqual(fuzz_corpus.last_packet(data), (len(data) - len(long), 6))
        self.assertEqual(fuzz_corpus.last_packet(middle + b'\xd2\x01x'), (len(middle), 2))
        self.assertEqual(dict(fuzz_corpus.openpgp_variants(data))['partial'][-9002:], b'\xd2\xe9' + bytes(9000))

    def test_marker_and_padding_are_put_around_and_between_packets(self):
        variants = dict(fuzz_corpus.openpgp_variants(b'\xc1\x03abc\xd2\x01x'))
        around = fuzz_corpus.MARKER + fuzz_corpus.PADDING
        self.assertEqual(variants['ignored-around'][:len(around)], around)
        self.assertEqual(variants['ignored-before-last'],
                         b'\xc1\x03abc' + fuzz_corpus.PADDING + fuzz_corpus.MARKER + b'\xd2\x01x')
        for packet in (fuzz_corpus.MARKER, fuzz_corpus.PADDING):
            self.assertEqual(packet[1], len(packet) - 2)

    def test_missing_seeds_are_an_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            seeds, fuzz_corpus.SEEDS = fuzz_corpus.SEEDS, Path(tmp)
            try:
                with self.assertRaises(SystemExit):
                    fuzz_corpus.write_corpus(Path(tmp))
            finally:
                fuzz_corpus.SEEDS = seeds


if __name__ == '__main__':
    unittest.main()
