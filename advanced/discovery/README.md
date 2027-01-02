# Offline discovery
Linux prerequisites: Python 3, binutils (readelf), C compiler for tests.
Run: python3 advanced/discovery/discover.py elf PATH
Docker: docker save IMAGE -o image.tar; python3 advanced/discovery/discover.py docker image.tar
Tests: cd advanced/discovery && python3 -m unittest -v
Only scans ELF symbol tables and Docker-save layers up to 32 MiB per inspected member. No execution or extraction to disk of archive paths. Historical layers may include deleted files; stripped binaries, static inlining, OCI-only layouts and larger layers are limitations. Use trusted local archives; this is not a sandbox for hostile files. Symbol indicators do not prove actual cryptographic use.
