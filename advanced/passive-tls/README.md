# Offline passive TLS evidence
Linux: install Go and libpcap-dev. Run go mod tidy, go test ./..., go run . FILE.pcap. Only authorized offline captures. Reports record version and hello framing indicators, not negotiated TLS version or cipher. No TCP reassembly, live capture, decryption or full handshake validation. Test uses synthetic PCAP framing.
