# sush integration image: Debian trixie with ufw (enabled by the scenario).
FROM debian:trixie
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends nftables netcat-openbsd ufw \
 && rm -rf /var/lib/apt/lists/*
