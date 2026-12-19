import io
import os
import tempfile
import unittest
from contextlib import redirect_stdout

from dngrams import cli


class ParsingTests(unittest.TestCase):
    def test_tokenize_default_and_multi_delimiter(self):
        self.assertEqual(cli.tokenize("portal.dev-staging.api", ["."]),
                         ["portal", "dev-staging", "api"])
        self.assertEqual(cli.tokenize("dev-staging", [".", "-"]),
                         ["dev", "staging"])
        self.assertEqual(cli.tokenize("", ["."]), [])

    def test_parse_top_zones(self):
        self.assertEqual(cli.parse_top_zones("10"), (1, 10))
        self.assertEqual(cli.parse_top_zones("20-30"), (20, 30))
        self.assertEqual(cli.parse_top_zones("0"), (1, None))   # all
        self.assertEqual(cli.parse_top_zones("5-"), (5, None))  # 5..end
        self.assertEqual(cli.parse_top_zones("-8"), (1, 8))     # top 8
        with self.assertRaises(Exception):
            cli.parse_top_zones("20-x")
        with self.assertRaises(Exception):
            cli.parse_top_zones("30-20")                        # end < start

    def test_registered_root_fallback_no_suffixes(self):
        # defensive fallback when no suffix data: assume single-label TLD
        self.assertEqual(cli.registered_root("a.b.example.com"), "example.com")

    def test_registered_root_public_suffix(self):
        sfx, md = cli.DEFAULT_SUFFIXES, cli.DEFAULT_MAX_DEPTH
        self.assertIsNotNone(sfx, "baked suffixes should load")
        self.assertEqual(cli.registered_root("www.bbc.co.uk", sfx, md),
                         "bbc.co.uk")
        self.assertEqual(cli.registered_root("shop.foo.com.br", sfx, md),
                         "foo.com.br")
        # .abb is a TLD but must not swallow x.abb.com
        self.assertEqual(cli.registered_root("x.abb.com", sfx, md), "abb.com")


class RootsTests(unittest.TestCase):
    def _write(self, text):
        fd, path = tempfile.mkstemp(suffix=".txt")
        os.close(fd)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        self.addCleanup(os.remove, path)
        return path

    def test_load_roots_plain_list(self):
        # one host per line; '*.' stripped; blanks and '#' comments ignored
        path = self._write("*.stratus.abb.com\nabb.com\n\n# a comment\n")
        roots, md = cli.load_roots(path)
        self.assertEqual(roots, {("stratus", "abb", "com"), ("abb", "com")})
        self.assertEqual(md, 3)

    def test_load_zones_plain_and_tsv(self):
        # one zone per line; '#'/blank ignored; a trailing 'zone<TAB>count'
        # field is tolerated; order preserved, duplicates dropped
        path = self._write("a.example.com\n# note\n\nb.example.com\t5\n"
                           "a.example.com\n")
        self.assertEqual(cli.load_zones(path),
                         ["a.example.com", "b.example.com"])

    def test_apex_longest_match_and_left(self):
        roots = {("abb", "com"), ("stratus", "abb", "com")}
        md = 3
        self.assertEqual(cli.apex_root("app46.stratus.abb.com", roots, md),
                         "stratus.abb.com")
        self.assertEqual(cli.apex_root("sgportal.abb.com", roots, md),
                         "abb.com")
        self.assertEqual(
            cli.left_of_root("app46.stratus.abb.com", "stratus.abb.com"),
            "app46")
        self.assertEqual(cli.left_of_root("stratus.abb.com", "stratus.abb.com"),
                         "")


class EndToEndTests(unittest.TestCase):
    SPEC = (
        "portal.dev-staging.api.example.com\n"
        "webmaster.dev.example.com\n"
        "c-panel.stage.example.com\n"
        "dev-panel.stage.example.com\n"
        "jenkins.app.example.com\n"
    )

    def _write(self, text):
        fd, path = tempfile.mkstemp(suffix=".txt")
        os.close(fd)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        self.addCleanup(os.remove, path)
        return path

    def _run(self, argv):
        buf = io.StringIO()
        with redirect_stdout(buf):
            cli.main(argv)
        return buf.getvalue().splitlines()

    def test_ngram_learns_production(self):
        path = self._write(self.SPEC)
        lines = self._run(["ngram", "-dl", path, "-g", "1",
                           "-pt", "0.5", "-p"])
        # (dev-staging,) -> portal is a certain production
        self.assertIn("portal.dev-staging.example.com,1.0", lines)
        # contested context stage -> {c-panel, dev-panel} each at 0.5
        self.assertIn("c-panel.stage.example.com,0.5", lines)
        self.assertIn("dev-panel.stage.example.com,0.5", lines)

    def test_freq_picks_busiest_zone(self):
        path = self._write(self.SPEC)
        lines = self._run(["freq", "-dl", path, "-tn", "1"])
        # stage.example.com is the busiest zone (2 hosts beneath it)
        self.assertTrue(all(l.endswith(".stage.example.com") for l in lines))
        self.assertIn("api.stage.example.com", lines)
        self.assertIn("jenkins.stage.example.com", lines)

    def test_freq_top_zones_range(self):
        # zones with distinct host counts: z3(3) > z2(2) > z1(1)
        corpus = ("aa.z3.example.com\nbb.z3.example.com\ncc.z3.example.com\n"
                  "aa.z2.example.com\nbb.z2.example.com\naa.z1.example.com\n")
        path = self._write(corpus)
        # pick rank 2 only -> just z2.example.com, skipping the busiest zone
        lines = self._run(["freq", "-dl", path, "--top-zones", "2-2"])
        self.assertTrue(lines)
        self.assertTrue(all(l.endswith(".z2.example.com") for l in lines))
        self.assertIn("aa.z2.example.com", lines)

    def test_zones_mode_emits_ranked_zones(self):
        path = self._write(self.SPEC)
        lines = self._run(["zones", "-dl", path])
        # busiest first; stage.example.com has 2 hosts, the rest have 1
        self.assertEqual(lines[0], "stage.example.com")
        self.assertEqual(set(lines), {
            "stage.example.com", "app.example.com", "dev.example.com",
            "api.example.com", "dev-staging.api.example.com"})

    def test_freq_zones_decouples_vocabulary_from_targets(self):
        path = self._write(self.SPEC)
        # zones come from the file (one of them, brandnew, is not in the corpus
        # at all); the wordlist still comes from -i
        zpath = self._write("app.example.com\nbrandnew.example.com\n")
        lines = self._run(["freq", "-dl", path, "--zones", zpath])
        # every candidate sits under a zone named in the file, nothing else
        self.assertTrue(all(l.endswith(".app.example.com")
                            or l.endswith(".brandnew.example.com")
                            for l in lines))
        # 'portal' only ever appears under dev-staging/api in the corpus, yet it
        # is applied to the file's zones -> vocabulary is global, not per-zone
        self.assertIn("portal.brandnew.example.com", lines)
        self.assertIn("jenkins.app.example.com", lines)


if __name__ == "__main__":
    unittest.main()
