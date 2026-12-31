import tempfile
import unittest
from pathlib import Path

from gateway import config


class UiServingTest(unittest.TestCase):
    def test_fallback_when_dist_missing(self):
        with tempfile.TemporaryDirectory() as d:
            old = config.DIST_DIR
            config.DIST_DIR = Path(d)
            try:
                self.assertEqual(config.ui_html("portal", "LEGACY"), "LEGACY")
            finally:
                config.DIST_DIR = old

    def test_dist_preferred_and_read_per_request(self):
        with tempfile.TemporaryDirectory() as d:
            old = config.DIST_DIR
            config.DIST_DIR = Path(d)
            try:
                (Path(d) / "portal.html").write_text("REACT __USER__", encoding="utf-8")
                self.assertEqual(config.ui_html("portal", "LEGACY"), "REACT __USER__")
                (Path(d) / "portal.html").unlink()
                self.assertEqual(config.ui_html("portal", "LEGACY"), "LEGACY")
            finally:
                config.DIST_DIR = old

    def test_no_selkies_default(self):
        self.assertIn("no-selkies-workspace", config.NO_SELKIES_GROUPS)


if __name__ == "__main__":
    unittest.main()
