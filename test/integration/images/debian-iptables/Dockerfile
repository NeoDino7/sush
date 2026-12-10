# sush integration image: Debian trixie with iptables and iptables-persistent.
# The debconf answers stop iptables-persistent from asking whether to save the
# current rules during install.
FROM debian:trixie
ENV DEBIAN_FRONTEND=noninteractive
RUN printf '%s\n' \
      'iptables-persistent iptables-persistent/autosave_v4 boolean false' \
      'iptables-persistent iptables-persistent/autosave_v6 boolean false' \
    | debconf-set-selections \
 && apt-get update \
 && apt-get install -y --no-install-recommends nftables netcat-openbsd iptables iptables-persistent \
 && rm -rf /var/lib/apt/lists/*
