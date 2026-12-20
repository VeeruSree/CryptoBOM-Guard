"""Offline ELF and Docker-save archive indicator discovery; never executes inputs."""
import argparse
import io
import json
import re
import subprocess
import tarfile
import tempfile
from pathlib import Path

LIMIT = 32 * 1024 * 1024
SYMBOLS = re.compile(r"\b(?:MD5(?:_Init|_Update|_Final)?|SHA1(?:_Init|_Update|_Final)?|EVP_md5|EVP_sha1|DES_encrypt|RC4|RSA_public_encrypt|EVP_sha256|EVP_aes_256_gcm)\b")

def elf(data, label):
    if not data.startswith(b"\x7fELF"):
        return []
    if len(data) > LIMIT:
        raise ValueError("ELF exceeds size limit")
    with tempfile.NamedTemporaryFile() as f:
        f.write(data)
        f.flush()
        result = subprocess.run(["readelf", "-Ws", f.name], capture_output=True, text=True, timeout=15, check=True)
    return [{"file": label, "symbol": s, "kind": "elf-symbol-indicator"} for s in sorted(set(SYMBOLS.findall(result.stdout)))]

def bounded(member, archive):
    if not member.isfile() or member.size > LIMIT:
        raise ValueError("unsupported archive member or size")
    with archive.extractfile(member) as f:
        return f.read(LIMIT + 1)

def docker(path):
    findings = []
    with tarfile.open(path, "r:*") as outer:
        manifest = json.loads(bounded(outer.getmember("manifest.json"), outer))
        layers = sorted({layer for image in manifest for layer in image["Layers"]})
        if len(layers) > 128:
            raise ValueError("too many layers")
        for layer in layers:
            with tarfile.open(fileobj=io.BytesIO(bounded(outer.getmember(layer), outer)), mode="r:*") as inner:
                for index, member in enumerate(inner):
                    if index >= 100000:
                        raise ValueError("too many layer members")
                    if not member.isfile():
                        continue
                    with inner.extractfile(member) as f:
                        if f.read(4) != b"\x7fELF":
                            continue
                        if member.size > LIMIT:
                            raise ValueError("ELF layer member exceeds size limit")
                        findings.extend(elf(b"\x7fELF" + f.read(LIMIT), layer + ":" + member.name))
    return findings

def main():
    p = argparse.ArgumentParser()
    p.add_argument("mode", choices=["elf", "docker"])
    p.add_argument("path", type=Path)
    a = p.parse_args()
    if a.mode == "elf":
        if a.path.stat().st_size > LIMIT:
            raise ValueError("ELF exceeds size limit")
        result = elf(a.path.read_bytes(), str(a.path))
    else:
        result = docker(a.path)
    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()
