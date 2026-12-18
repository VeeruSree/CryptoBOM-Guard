import io
import json
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path
from discover import elf, docker

def add(tar, name, data):
    info = tarfile.TarInfo(name)
    info.size = len(data)
    tar.addfile(info, io.BytesIO(data))

class DiscoveryTests(unittest.TestCase):
    def test_non_elf(self):
        self.assertEqual(elf(b"MD5", "text"), [])

    def test_elf_and_docker(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / "demo.c").write_text("void MD5(void) {} int main(void) { MD5(); return 0; }")
            subprocess.run(["cc", "-o", str(p / "demo"), str(p / "demo.c")], check=True)
            data = (p / "demo").read_bytes()
            self.assertIn("MD5", [x["symbol"] for x in elf(data, "demo")])
            layer = io.BytesIO()
            with tarfile.open(fileobj=layer, mode="w") as t:
                add(t, "usr/bin/demo", data)
            with tarfile.open(p / "image.tar", "w") as t:
                add(t, "manifest.json", json.dumps([{"Layers": ["layer.tar"]}]).encode())
                add(t, "layer.tar", layer.getvalue())
            self.assertIn("MD5", [x["symbol"] for x in docker(p / "image.tar")])

if __name__ == "__main__":
    unittest.main()
