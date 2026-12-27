import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from nansu import chain
from nansu.web_ui import HTML_STUDIO, write_studio_html


class WebUiTest(unittest.TestCase):
    def test_write_studio_html_creates_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "sub" / "studio.html"
            written = write_studio_html(out)
            self.assertEqual(written, out)
            self.assertTrue(out.exists())
            self.assertEqual(out.read_text(encoding="utf-8"), HTML_STUDIO)

    @unittest.skipUnless(shutil.which("node"), "node is required to execute studio JS")
    def test_studio_chain_matches_python_keystream(self):
        m = re.search(r"const chain = \(seed, n\) => \{.*?\n\};", HTML_STUDIO, re.S)
        self.assertIsNotNone(m, "chain() helper not found in HTML_STUDIO")
        js = (
            m.group(0)
            + "\nconst seed = [1, 2, 3, 4, 5];"
            + "\nconsole.log(chain(seed, 10).join(''));"
            + "\nconsole.log(chain(seed, 0).join(''));"
        )
        res = subprocess.run(
            ["node", "-e", js], check=True, capture_output=True, text=True
        )
        lines = res.stdout.splitlines()
        self.assertEqual(lines[0], chain.keystream("12345", 10))
        self.assertEqual(lines[0], "3579882676")
        self.assertEqual(lines[1], "")


if __name__ == "__main__":
    unittest.main()
