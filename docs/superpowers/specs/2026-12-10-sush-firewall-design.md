# sush: one command language across distros, v1 = `firewall`

## Context

Admins juggling Arch, Debian and RHEL boxes have to remember ufw, firewalld, nft and iptables syntax, and which one is in charge on each machine. `sush` lets you type one readable command (`firewall allow input from 1.1.1.1 port 53`), detects the distro and the firewall that is actually in control, translates the command into the right native command(s), shows them, and runs them. Firewall is the first command family. Later families (packages, services) and auto-installing missing packages are future work. The project folder `/home/claude/sush` is empty (only `.remember/`), so this is greenfield.

Key finding that shaped the design: on nftables an `accept` in one table does not stop a `drop` in another table (confirmed in the nftables wiki, "Base chain priority"). So a raw-nft allow rule is useless while ufw/firewalld (or any other dropping base chain) is active. Rules must go into whatever is doing the dropping.

## Decisions (agreed with the user)

| Topic | Decision |
|---|---|
| Form | One Go binary. `sush firewall ...` from any shell; `firewall ...` via argv[0] symlink; `sush` with no args opens an interactive prompt that handles sush commands and passes everything else to the real shell. Not a login-shell replacement. |
| Backend choice | `auto` (default): active ufw or firewalld first, else raw nft, else iptables. **Switchable knob**: `backend = auto \| ask \| ufw \| firewalld \| nft \| iptables` in `/etc/sush/config`; `--backend X` flag overrides config. `ask` lists detected candidates with their state and lets the user pick each time. |
| Run mode | Show the exact native command(s), then run them. `--dry-run` prints only. y/N prompt only when a change could cut the current SSH session; `--yes` skips it. |
| Rule ordering | **First added wins** among sush rules, on every backend (ufw semantics). |
| Precedence vs foreign rules | **Existing rules first.** Rules sush did not create are evaluated before sush rules on every backend; sush rules sit after them but before any trailing catch-all drop/reject, so allows still work. sush warns when it can tell a new rule is shadowed (by an earlier sush rule or a simple foreign rule) but does not block it. |
| Default policy | v1 includes `firewall default deny\|allow in\|out`, with loopback + established/related kept open. `allow` warns when nothing is dropping (allow would be a no-op). |
| SSH safety | **Smart, visible rule.** Before a change, the guard checks whether the current SSH client (`$SSH_CONNECTION`) would still get in. If not, or unknown, it prompts and offers to first add `allow in from <client-ip> port <ssh-port> proto tcp`: a normal sush rule that shows in `list` and can be deleted (with a lockout warning). No hidden pinned allow. |
| Auto order refinement (Claude's call, follows "active manager first") | Active ufw/firewalld, then an **existing iptables ruleset that drops** (legacy, or tables created by iptables-nft such as for iptables-persistent), then raw nft, then iptables. sush never writes nft-native syntax into tables iptables-nft manages. If more than one independent ruleset drops on the same hook, refuse with a list of them and suggest `--backend`. **Sticky:** once sush rules exist somewhere (`inet sush` or a `sush_in`/`sush_out` chain in nft, `SUSH-INPUT`/`SUSH-OUTPUT` in an iptables variant), auto keeps using that backend unless ufw/firewalld is active, and warns about any other ruleset that also drops (its drops apply no matter what sush allows) instead of switching or refusing. Added after the user asked what a hand-typed `iptables -A INPUT ... -j DROP` does next to sush. |
| Persistence | Permanent by default; `--temp` = runtime only (until reboot/reload). |
| Protocol | A port without `proto` means tcp + udp. |
| Language | Go 1.22 (installed here), `CGO_ENABLED=0` static binary, zero runtime deps. |

## Goals / non-goals / anti-goals

- **Goal:** the same sush command gives the same effective filtering on Arch, Debian (and Ubuntu via ID_LIKE) and RHEL family (RHEL/Rocky/Alma/Fedora via ID_LIKE), whichever of ufw/firewalld/nft/iptables is in control.
- **Non-goals (v1):** package installation; other command families; NAT/port forwarding/rate limiting/logging; interface matching (`on IFACE`, firewalld rich rules cannot express it per rule); BSD/macOS; implementing a POSIX shell.
- **Anti-goals:** locking the user out of SSH; rules that silently do nothing; rewriting the user's own firewall config files beyond one clearly marked `include` line (no backup file: a one-line append is easy to undo by hand); rules that vanish on reboot without saying so.

## Command language (v1)

```
firewall allow|deny|reject [in|out] [from ADDR] [to ADDR] [port PORTS] [proto tcp|udp]
firewall delete <same rule as it was added>
firewall default deny|allow in|out
firewall list            # backend's native listing, labelled with backend name
firewall status          # distro, candidates, chosen backend and why, default policy state
global flags: --dry-run  --temp  --backend X  --yes
```
- Direction synonyms: `in|input|incoming`, `out|output|outgoing`; default `in`.
- ADDR: IPv4, IPv6, CIDR, `any` (parse with `net/netip`). Rule family is inferred from addresses; no address = both families. Mixing v4 and v6 in one rule is an error.
- PORTS: `53`, `80,443`, `8000-8100`. `port` without `proto` = tcp+udp.
- Each rule has a canonical text form (`allow in from 1.1.1.1 port 53`) used for display, comments/tags and delete matching.

Example: `firewall allow input from 1.1.1.1 port 53` renders as
- **ufw:** `ufw allow from 1.1.1.1 to any port 53 comment 'sush'`
- **firewalld:** two rich rules (tcp, udp), `rule family="ipv4" priority="1000" source address="1.1.1.1" port port="53" protocol="tcp" accept`, applied runtime and `--permanent`
- **nft:** `nft add rule <table> sush_in ip saddr 1.1.1.1 meta l4proto { tcp, udp } th dport 53 accept comment "sush: allow in from 1.1.1.1 port 53"`
- **iptables:** `iptables -A SUSH-INPUT -s 1.1.1.1 -p tcp --dport 53 -m comment --comment "sush: ..." -j ACCEPT` + the same with `-p udp`

## Architecture

```
cmd/sush/main.go            argv[0] dispatch (sush | firewall), global flags
internal/detect/            distro from /etc/os-release (ID, ID_LIKE); backend probes
internal/config/            /etc/sush/config, key = value; flag > config > auto
internal/runner/            Cmd = argv []string (never shell strings); print, dry-run,
                            sudo prefix when euid != 0, execute, capture output
internal/firewall/
  rule.go                   Rule struct, tokenizer/parser, validation, canonical text
  backend.go                interface: Name, Probe(installed, active), Add, Delete,
                            Default, List, Persist; returns []Cmd (pure, testable)
  select.go                 auto / ask / forced selection
  guard.go                  SSH lockout guard
  ufw.go firewalld.go nft.go iptables.go
internal/shell/             REPL: line editing, history, completion; builtins cd/export/exit/help;
                            else `$SHELL -c line` (fallback /bin/sh), stdio on the TTY
```
Backends render argv lists from a Rule with no side effects, so they're tested via golden files. Commands that read state (`nft -j list`, `firewall-cmd --list-rich-rules`) go through the runner interface so tests can stub them.

### Detection
- Distro: `ID`/`ID_LIKE` maps to `arch | debian | rhel`. Used for persistence paths, services and hints.
- ufw: installed and `ufw status` says `Status: active`. firewalld: `firewall-cmd --state` = `running`. nft: binary present. iptables: binary present, plus whether it is the nft or legacy variant (`iptables -V`).
- Detection itself needs root for some probes: use `sudo -n` when not root and report clearly if it fails.

### Backend specifics
- **Placement rule shared by nft/iptables:** the jump into the sush chain goes after the chain's existing rules, but before a trailing catch-all drop/reject (a final drop/reject rule with no address/port/proto match, e.g. `-j REJECT`, or Arch's `pkttype host limit ... reject`). The chain policy is left to `firewall default`.
- **ufw:** append, which gives both first-added-wins and existing-first natively. Rules tagged `comment 'sush: <canonical rule>'` so `list`/`delete`/shadow checks can recognise them. `--temp` is not supported (ufw has no runtime-only mode), so error clearly. `default deny in`: `ufw default deny incoming`, then `ufw --force enable` if inactive (session safety comes from the SSH guard). Delete: `ufw delete <rule>`. List: `ufw status numbered`. Verify exact syntax (`from X to any port P`) against `man ufw` in the Debian container.
- **firewalld:** inbound rules are rich rules in the default zone (`--get-default-zone`). First-added-wins via **ascending positive priorities** in a sush-reserved range (1000 to 32000): next = (highest priority in that range already present) + 1, read from `--list-rich-rules`. Positive priority puts rules in the zone's `_post` chain, after existing rich rules and zone services/ports (existing first) but before the zone's final reject, so allows still work. Rich rules have no comment field, so sush recognises its own rules by priority range and parses them back into Rules. The tcp/udp halves of one rule share a priority. `family` is required whenever an address is set. Persistent = apply runtime and `--permanent` (no reload); `--temp` = runtime only. Outbound: policy object `sush-out` (ingress zone HOST, egress zone ANY) holding rich rules, which needs firewalld >= 0.9 (check the version and error otherwise). `default deny in` = `--set-target=DROP` on the default zone (session safety comes from the SSH guard); `allow` = `ACCEPT`. Delete: `--remove-rich-rule` with the exact rendered text.
- **nft (raw):** sush owns regular chains `sush_in` / `sush_out`. Placement: if exactly one non-iptables-managed filter base chain exists on the input (or output) hook (e.g. Arch's stock `inet filter input`, policy drop), add the sush chain to **that** table and place `jump sush_in` per the shared placement rule. Otherwise create `table inet sush` with its own base chains (policy accept). Rules are appended (first added wins). Each carries `comment "sush: <canonical rule>"`; delete looks up the handle via `nft -j -a list chain` and matches the comment. Defaults: base-chain policy, preceded in `sush_in` by `ct state established,related accept`, `iif lo accept`, essential ICMP/ICMPv6 (session safety comes from the SSH guard). Persistence: snapshot every table sush touched (`nft -s list table`, so in host-table mode the whole host table) to `/etc/sush/sush.nft`, each preceded by `table X` + `delete table X` so it reloads cleanly, and make sure the distro config ends with one `include "/etc/sush/sush.nft"` line (Debian/Arch `/etc/nftables.conf`, RHEL `/etc/sysconfig/nftables.conf`), then `systemctl enable nftables`.
- **iptables:** chains `SUSH-INPUT` / `SUSH-OUTPUT` (and the same for `ip6tables`), with the jump into INPUT/OUTPUT placed per the shared placement rule. Works with both the legacy and nft variants, using whichever variant holds the existing ruleset. Rules appended with `-m comment`. Port lists use `-m multiport --dports`, ranges `--dport a:b`, and tcp+udp gives two rules. Delete: `-D` with the identical spec. Persistence: Debian `netfilter-persistent save` (iptables-persistent), RHEL `iptables-save > /etc/sysconfig/iptables` + `ip6tables-save` (iptables-services), Arch `/etc/iptables/iptables.rules` + `ip6tables.rules` and enable `iptables`/`ip6tables` services. If the persistence package is missing, warn that the rule only lasts until reboot and name the package (future: auto-install).

### SSH lockout guard
Client IP and server port come from `$SSH_CONNECTION` (fields 1 and 4). Outside SSH, the guard is off. Before any inbound deny/reject, delete of an allow, or `default deny in`, the guard simulates the client's packet against sush's own rules + default policy. Foreign rules it can't evaluate make the result "unknown". On "dropped" or "unknown", it prompts y/N and offers to first add `allow in from <client-ip> port <ssh-port> proto tcp` as a normal sush rule. `--yes` accepts the offer non-interactively. `default deny in` always keeps loopback and established/related open; it does **not** add a blanket port-22 allow.

### Shell mode
`sush` with no args opens a `sush>` prompt with history (`~/.local/state/sush/history`) and completion of the firewall grammar. Built-ins: `cd`, `export`, `exit`, `help`. A line whose first word is a sush command family goes to sush. Anything else runs as `$SHELL -c '<line>'` in sush's cwd/env with the terminal attached, so vim/top still work. Known limit: rc-file aliases and functions are not available. Pick a maintained Go line-editing library at implementation time (check current options via Context7).

## Repo and delivery
- `git init` in `/home/claude/sush`, `origin` = `git@github.com:NeoDino7/sush.git` (the user gave this; it exists and is empty), with `core.sshCommand = ssh -i ~/.ssh/github_zer0_ed25519 -o IdentitiesOnly=yes` (key the user named; read access confirmed). Module path `github.com/NeoDino7/sush`.
- Commit and push after each completed milestone. If a push is rejected (e.g. the key turns out to be read-only), keep committing locally and tell the user.
- `.gitignore`: `.remember/`, `.claude/`, `bin/`, `dist/`.
- After approval: save this design as `docs/superpowers/specs/2026-12-10-sush-firewall-design.md`, expand into a step-by-step plan with the writing-plans skill (`docs/superpowers/plans/`), then build.

## Build sequence
1. Scaffold: module, argv[0] dispatch, runner (print / dry-run / sudo).
2. Rule parser + validation + canonical text, table-driven tests.
3. Detection with fixture `os-release` files (arch, debian, ubuntu, rhel, rocky, alma, fedora) and stubbed probes.
4. Backends with golden tests, in order nft, iptables, ufw, firewalld: add, delete, default, list, persist, `--temp`.
5. Selection + config knob (`auto | ask | forced`) + `--backend`.
6. SSH guard.
7. Shell mode.
8. Container integration tests.
9. README: command reference + per-backend translation table.

## Verification
- `go vet ./... && go test ./...`: parser cases, golden renders (each backend x sample rules), detection fixtures, selection matrix (manager active/inactive, nft present/absent, knob values).
- `CGO_ENABLED=0 go build -o bin/sush ./cmd/sush`; `file bin/sush` shows a static binary.
- Integration only inside docker with `--cap-add NET_ADMIN` (each container has its own netns, so the host is untouched; the host only ever sees `--dry-run`):
  - `debian:trixie` + nftables, no manager: `firewall default deny in`, `firewall allow in from 1.1.1.1 port 53`, `firewall delete ...`, inspect `nft list ruleset`.
  - `debian:trixie` + ufw enabled with a hand-made `ufw allow 80`: sush rules append after it, first-added-wins holds, shadow warning fires for `deny in from 5.5.5.5 port 80`.
  - `archlinux` with the stock `/etc/nftables.conf` loaded: sush jumps into `inet filter input` after the existing rules but before the trailing rate-limited reject, and `firewall allow in port 80` actually admits traffic.
  - `almalinux:9` + firewalld (run dbus + `firewalld --nofork`): rich rules with ascending priorities from 1000, outbound policy object.
  - `debian:trixie` + iptables-persistent with a ruleset ending in `-j REJECT`: auto picks iptables (not nft), and the jump lands before the REJECT.
  - Two dropping rulesets on one hook: sush refuses and lists them.
  - SSH guard: set `SSH_CONNECTION` in the container, run `firewall default deny in`, check that the prompt offers the narrow allow.
  - Functional check: two containers on one docker network. The server applies `firewall deny in port 8080`, then the client's `nc -z` fails. After `firewall delete deny in port 8080` it succeeds.
- `--dry-run` on the host prints the expected native commands for the host's real setup.
