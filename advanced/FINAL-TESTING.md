# Kali Linux and dashboard demonstration
Use a fresh clone, not an existing dirty working directory. Kali ARM64 is suitable if compatible Rust, Go 1.24 and Node 22 are installed. Check versions before proceeding. Commands are adapted from successful Ubuntu CI; Kali execution is not yet verified.

```bash
sudo apt update
sudo apt install -y git python3 python3-venv build-essential binutils libpcap-dev
git clone --branch feature/infotact-advanced-modules https://github.com/veerusreelata-arch/CryptoBOM-Guard.git CryptoBOM-Guard-review
cd CryptoBOM-Guard-review
rustc --version
cargo --version
go version
node --version
npm --version
python3 -m venv .venv
source .venv/bin/activate
python -m pip install 'jsonschema>=4,<5'
bash advanced/demo.sh
python3 -m http.server 4173 --bind 127.0.0.1 --directory advanced/dashboard/dist
```
Open http://127.0.0.1:4173 in the Kali browser. Use Ctrl+C to stop the server. The demo generates controlled ELF, Docker-save and offline PCAP fixtures; no live network capture or publishing occurs.
For unit tests run cargo test --locked --manifest-path advanced/ast/Cargo.toml; (cd advanced/discovery && python3 -m unittest -v); (cd advanced/passive-tls && go test -mod=readonly -v ./...); (cd advanced && python3 -m unittest -v test_integration).
Browser automation is verified on Ubuntu 24.04 CI, not Kali. Download integrated-evidence from successful CI to preview without building. Locate the dist folder and serve it locally.
Deployment plan: after explicit approval, build demo-only assets in the existing Pages workflow, copy dist into public/advanced/ before upload, preserve public/index.html and legacy reports, validate both URLs and retain previous deployment for rollback. Never publish real scanner evidence. No deployment performed.
