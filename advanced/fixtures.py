import io,json,tarfile,subprocess
from pathlib import Path
p=Path("fixtures");p.mkdir(exist_ok=True)
(p/"demo.c").write_text("void MD5(void) {} int main(void){MD5();return 0;}")
subprocess.run(["cc","-o",str(p/"demo"),str(p/"demo.c")],check=True)
with tarfile.open(p/"layer.tar","w") as t:t.add(p/"demo",arcname="usr/bin/demo")
with tarfile.open(p/"image.tar","w") as t:
    data=json.dumps([{"Layers":["layer.tar"]}]).encode()
    info=tarfile.TarInfo("manifest.json");info.size=len(data);t.addfile(info,io.BytesIO(data))
    t.add(p/"layer.tar",arcname="layer.tar")
