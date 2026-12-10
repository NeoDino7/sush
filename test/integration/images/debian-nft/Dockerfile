# sush integration image: Debian trixie with nftables and no firewall manager.
# iptables is installed too: the debian-nft scenario adds an iptables-nft rule
# to check that sush stays on nft and warns about the other ruleset.
# sudo and the user admin (passwordless sudo) are for the sudo-guard
# scenario, which runs sush through sudo the way an SSH user would.
FROM debian:trixie
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends nftables netcat-openbsd iptables sudo \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -m -s /bin/bash admin \
 && echo 'admin ALL=(ALL) NOPASSWD: ALL' >/etc/sudoers.d/admin \
 && chmod 0440 /etc/sudoers.d/admin
