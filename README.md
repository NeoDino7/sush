# sush

One command language for Linux firewalls, the same on Arch, Debian (and
Ubuntu) and the RHEL family (Rocky, Alma, Fedora).

```
firewall allow input from 1.1.1.1 port 53
```

sush finds out which firewall is in charge on the machine (ufw, firewalld,
nftables or iptables), translates the command into that tool's native
commands, prints them, and runs them. You type the same rule everywhere;
sush deals with the syntax, the rule order and making it survive a reboot.

Firewall is the first command family. Packages and services may follow.

## Install

sush is one static Go binary with no runtime dependencies.

```
CGO_ENABLED=0 go build -o bin/sush ./cmd/sush
sudo install -m 0755 bin/sush /usr/local/bin/sush
sudo ln -s sush /usr/local/bin/firewall
```

The `firewall` symlink lets you type `firewall ...` instead of
`sush firewall ...`. Run as a normal user, sush uses `sudo` for every
command that reads or changes the firewall, and prints each one first.

## Commands

```
firewall allow|deny|reject [in|out] [from ADDR] [to ADDR] [port PORTS] [proto tcp|udp|any]
firewall delete <rule, as it was added>
firewall default deny|allow in|out
firewall list
firewall status
firewall help
```

- Direction: `in`, `input`, `incoming` or `out`, `output`, `outgoing`.
  Without one, the rule is inbound.
- ADDR: an IPv4 or IPv6 address or CIDR, or `any`. The rule's IP family
  follows from its addresses; without any it covers both IPv4 and IPv6.
- PORTS: `53`, `80,443` or `8000-8100` (at most 15 entries, a range counts
  as 2). A port without `proto` means tcp and udp.
- `deny` drops packets silently, `reject` answers with an error.
- `delete` takes the rule exactly as it was added (`firewall list` shows it).
- `default deny in` keeps loopback, established connections and essential
  ICMP open.

Flags, anywhere on the line:

| Flag | Meaning |
|---|---|
| `--dry-run` | print the native commands, change nothing |
| `--temp` | runtime only: gone after a reboot or a firewall reload |
| `--yes` | answer the SSH lockout prompt with yes (see below) |
| `--backend NAME` | `auto`, `ask`, `ufw`, `firewalld`, `nft` or `iptables` |

`sush` with no arguments opens a `sush>` prompt with history
(`~/.local/state/sush/history`) and Tab completion of the firewall grammar.
Firewall lines run in sush; `cd`, `export`, `exit` and `help` are built in;
every other line runs in your `$SHELL` with the terminal attached, so vim and
top work. Aliases and functions from your shell's rc files are not loaded.
Flags given to `sush` itself (`sush --dry-run`) apply to every line.

## One rule, four backends

`firewall allow input from 1.1.1.1 port 53` as sush runs it on each backend
(output of `--dry-run`, rule lines only):

**ufw**
```
> ufw allow in from 1.1.1.1 to any port 53 comment 'sush: allow in from 1.1.1.1 port 53'
```

**firewalld** (tcp and udp, at runtime and permanently)
```
> firewall-cmd --zone public --add-rich-rule 'rule priority="1000" family="ipv4" source address="1.1.1.1" port port="53" protocol="tcp" accept'
> firewall-cmd --zone public --add-rich-rule 'rule priority="1000" family="ipv4" source address="1.1.1.1" port port="53" protocol="udp" accept'
> firewall-cmd --permanent --zone public --add-rich-rule 'rule priority="1000" family="ipv4" source address="1.1.1.1" port port="53" protocol="tcp" accept'
> firewall-cmd --permanent --zone public --add-rich-rule 'rule priority="1000" family="ipv4" source address="1.1.1.1" port port="53" protocol="udp" accept'
```

**nft**
```
> nft -f - <<'EOF'
add rule inet sush sush_in ip saddr 1.1.1.1 meta l4proto { tcp, udp } th dport 53 accept comment "sush: allow in from 1.1.1.1 port 53"
EOF
```

**iptables**
```
> iptables -A SUSH-INPUT -s 1.1.1.1/32 -p tcp --dport 53 -m comment --comment 'sush: allow in from 1.1.1.1 port 53' -j ACCEPT
> iptables -A SUSH-INPUT -s 1.1.1.1/32 -p udp --dport 53 -m comment --comment 'sush: allow in from 1.1.1.1 port 53' -j ACCEPT
```

The first change on a machine also prints the setup: sush's chains, the
jump into them, and the save step (see Persistence).

## Which backend sush uses

With `backend = auto` (the default) sush picks, in this order:

1. an active manager: ufw when `ufw status` says active, firewalld when it
   is running (both active is an error: pick one with `--backend`);
2. wherever sush rules already live (a sush chain in nftables or iptables),
   so switching tools later does not strand your rules;
3. an existing iptables ruleset that drops traffic (legacy, or iptables-nft
   tables such as the ones iptables-persistent loads);
4. nftables;
5. iptables.

When more than one independent ruleset drops traffic, sush refuses and
lists them, because a drop anywhere wins over an accept elsewhere and a
rule added to the wrong one would do nothing. Choose with `--backend`.

The knob lives in `/etc/sush/config` (or the file named by `SUSH_CONFIG`):

```
# auto | ask | ufw | firewalld | nft | iptables
backend = auto
```

`ask` lists the backends found on the machine with their state and lets you
pick one each time. `--backend NAME` overrides the file for one command.
`firewall status` shows the distro, every candidate, the chosen backend and
why, and the default policy in each direction.

## Rule order

- **First added wins** among sush rules, on every backend.
- **Existing rules first.** Rules sush did not create are evaluated before
  sush rules. sush rules go after them but before a trailing catch-all
  drop or reject, so an allow still works.
- sush warns when a new rule can never match because an earlier rule
  already covers it, and it does nothing when the rule already exists.
- An `allow` on a machine where nothing drops traffic changes nothing; sush
  says so and names `firewall default deny in`.

Per backend:

| Backend | Where sush rules go |
|---|---|
| ufw | appended, tagged `comment 'sush: <rule>'` |
| firewalld | rich rules with priorities 1000, 1001, ... in the default zone (inbound) or in the `sush-out` policy (outbound, firewalld 0.9+) |
| nft | chains `sush_in` / `sush_out` in the table that already filters, or in a new `table inet sush`; each rule carries `comment "sush: <rule>"` |
| iptables | chains `SUSH-INPUT` / `SUSH-OUTPUT` for iptables and ip6tables, jumped to from INPUT / OUTPUT before any trailing REJECT |

On firewalld, zone services such as `ssh` are evaluated before sush rules,
so `deny in port 22` does nothing while the zone allows the ssh service;
sush warns about it.

## SSH lockout guard

Over SSH (`$SSH_CONNECTION` is set), before an inbound deny or reject, the
delete of an inbound allow, or `default deny in`, sush checks whether your
session would still get in. If it would not, or sush cannot tell, it warns
and offers to first add a narrow rule for your client:

```
warning: this change may lock out your SSH session from 203.0.113.7 (port 22)
Add "allow in from 203.0.113.7 port 22 proto tcp" first? [Y/n]
```

That rule is a normal sush rule: it shows in `firewall list` and can be
deleted. `--yes` accepts the offer without asking. Without a terminal and
without `--yes`, sush refuses the change.

## Persistence

Changes are permanent unless `--temp` is given.

| Backend | How rules survive a reboot |
|---|---|
| ufw | ufw saves every change itself (`--temp` is refused) |
| firewalld | each change is made at runtime and with `--permanent` |
| nft | sush's tables are saved to `/etc/sush/sush.nft`, and one `include "/etc/sush/sush.nft"` line is added to `/etc/nftables.conf` (Arch, Debian) or `/etc/sysconfig/nftables.conf` (RHEL); `nftables.service` is enabled |
| iptables | Debian: `netfilter-persistent save` (package iptables-persistent); RHEL: `iptables-save` to `/etc/sysconfig/iptables` and `ip6tables` (package iptables-services); Arch: `/etc/iptables/iptables.rules` and `ip6tables.rules`, services enabled |

When the persistence package is missing, sush says the rule lasts only
until reboot and names the package to install.

## Limits

- Filtering only: no NAT, port forwarding, rate limiting or logging.
- No interface matching (`on eth0`).
- Linux only: Arch, Debian/Ubuntu and RHEL-family distros.
- sush does not install packages.
- The `sush>` prompt is not a POSIX shell; it passes other lines to yours.

## Development

```
go vet ./... && go test ./...
test/integration/run.sh            # docker, all scenarios
test/integration/run.sh arch-nft   # one scenario
```

The integration scenarios run every backend for real inside containers
(`--cap-add NET_ADMIN`), each in its own network namespace, so the host
firewall is never touched. Run sush itself on a host with `--dry-run` first.
