# sush integration image: Debian trixie with nftables and no firewall manager.
# iptables is installed too: the debian-nft scenario adds an iptables-nft rule
# to check that sush stays on nft and warns about the other ruleset.
FROM debian:trixie
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends nftables netcat-openbsd iptables \
 && rm -rf /var/lib/apt/lists/*
