# sush integration image: Arch Linux with nftables and its stock /etc/nftables.conf.
FROM archlinux:latest
RUN pacman -Syu --noconfirm --needed nftables openbsd-netcat \
 && rm -rf /var/cache/pacman/pkg/*
