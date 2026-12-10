# sush firewall v1 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A single static Go binary `sush` whose `firewall` command translates one readable rule language into ufw, firewalld, nft or iptables commands on Arch, Debian and RHEL, shows them and runs them, plus an interactive `sush>` prompt.

**Architecture:** Parse words into a `Rule`, gather host `Facts` (distro, which firewall tools exist and are active), choose a backend (auto / ask / forced), let the backend turn the rule into argv-only `runner.Cmd`s (reading live state through `runner.Runner.Query`), then print and apply them through `runner.Runner.Apply`. Backends are side-effect free apart from `Query`, so every translation is unit-tested against a fake runner with real captured outputs; Docker containers prove the commands work.

**Tech Stack:** Go 1.22 stdlib, `github.com/ergochat/readline` v0.1.3 (shell mode only), Docker for integration tests.

**Spec:** `docs/superpowers/specs/2026-12-10-sush-firewall-design.md`

## Global Constraints

- Go 1.22, module `github.com/NeoDino7/sush`, release build `CGO_ENABLED=0 go build -o bin/sush ./cmd/sush`.
- Only third-party dependency: `github.com/ergochat/readline v0.1.3`. Everything else is stdlib.
- Commands are argv slices (`runner.Cmd.Argv`); never build or run shell strings. Multi-line input (nft scripts, files written with `tee`) goes in `Cmd.Stdin`.
- Never apply firewall changes on the host. Host runs only `--dry-run`; real changes happen only inside Docker containers started with `--cap-add NET_ADMIN --cap-add NET_RAW`.
- No em dashes anywhere: code, user-facing output, comments, docs.
- Names: nft own table `inet sush`, base chains `input`/`output` at `priority 10`, regular chains `sush_in`/`sush_out`; iptables chains `SUSH-INPUT`/`SUSH-OUTPUT`; firewalld sush priority range `1000..32000`, outbound policy `sush-out`.
- Tags: sush rules carry comment `sush: <canonical rule>`; baseline rules carry comment `sush-base`.
- Paths: config `/etc/sush/config` (env `SUSH_CONFIG` overrides, for tests); nft snapshot `/etc/sush/sush.nft`. No backup files (user decision: a one-line `include` append needs no `.bak`).
- Exit codes: 0 success, 1 runtime error or refusal, 2 usage error.
- Each task ends with `go vet ./... && go test ./...` green, then commit and `git push origin main` (origin already set, SSH key configured in repo config).

## Review Focus

1. Non-root user on Debian, where `/usr/sbin` is not in `PATH`: `ufw`, `nft` and `iptables` must still be detected. Pinned by `TestLookBinFallsBackToSbin` in Task 1.
2. `$SHELL` pointing at sush itself (someone made sush their login shell): passthrough must not recurse into sush, it falls back to `/bin/sh`. Pinned by `TestPassthroughShellAvoidsSelf` in Task 13.
3. Port lists longer than iptables multiport and ufw accept (15 entries, a range counts as 2): parse error that names the limit. Pinned by a `TestParseRuleErrors` row in Task 2.
4. Non-TTY stdin (cron, scripts, `ssh host firewall ...`) when a prompt would be needed (SSH guard or `backend = ask`): never hang, exit 1 with a message naming `--yes` or `--backend`. Pinned by `TestRunGuardNonInteractiveRefuses` and `TestRunAskNonInteractive` in Task 12.
5. Running the same command twice: a second identical `allow` is a no-op that prints `already present`, and repeated persistence never appends the nft `include` line twice. Pinned by `TestRunDuplicateIsNoop` (Task 12) and `TestNftPersistIncludeIdempotent` (Task 6).

---

### Task 1: Module scaffold and command runner

**Files:**
- Create: `go.mod`, `internal/runner/runner.go`, `internal/runner/fake.go`
- Test: `internal/runner/runner_test.go`

**Interfaces:**
- Produces:
  - `type Cmd struct { Argv []string; Stdin string; Optional bool }` (`Optional`: failure becomes a warning)
  - `func (c Cmd) String() string`: args joined by spaces; an arg containing a space or any of `'"$\`{}()<>|&;*?` is wrapped in single quotes; when `Stdin != ""` append ` <<'EOF'\n` + Stdin (with trailing newline ensured) + `EOF`.
  - `type Runner interface { Query(c Cmd) (string, error); Apply(c Cmd) error }`
  - `type Exec struct { DryRun bool; Sudo bool; Out io.Writer }`: `Apply` writes `> ` + (`sudo ` if Sudo) + `c.String()` + `\n` to Out, returns nil without executing when DryRun, else runs with combined output captured and returns `fmt.Errorf("%s failed: %v: %s", c.Argv[0], err, strings.TrimSpace(output))` on failure. `Query` always executes (also in DryRun), prefixes `sudo -n` when Sudo, returns stdout, and puts stderr in the error.
  - `func LookBin(name string) (string, bool)`: `exec.LookPath`, then `/usr/sbin/<name>`, then `/sbin/<name>`. Implemented via unexported `lookBin(name string, extra []string)`. Exec resolves `Argv[0]` with LookBin when not using sudo.
  - `type Fake struct { Responses map[string]Response; Queried, Applied []Cmd; FailApply map[string]error }`, `type Response struct { Out string; Err error }`. Key is `strings.Join(c.Argv, " ")`. Unknown Query key returns `"", fmt.Errorf("fake: no response for %q", key)`.

- [ ] **Step 1: `go mod init github.com/NeoDino7/sush`, set `go 1.22` in go.mod.**
- [ ] **Step 2: Write failing tests**

```go
func TestCmdString(t *testing.T) {
    c := Cmd{Argv: []string{"ufw", "allow", "comment", "sush: allow in port 80"}}
    assertEq(t, c.String(), "ufw allow comment 'sush: allow in port 80'")
    c = Cmd{Argv: []string{"nft", "-f", "-"}, Stdin: "add table inet sush"}
    assertEq(t, c.String(), "nft -f - <<'EOF'\nadd table inet sush\nEOF")
}
func TestExecDryRunPrintsAndSkips(t *testing.T)  // Exec{DryRun:true,Out:&buf}.Apply(Cmd{Argv:{"false"}}) == nil; buf == "> false\n"
func TestExecSudoPrefix(t *testing.T)            // DryRun+Sudo, Apply nft list ruleset; buf == "> sudo nft list ruleset\n"
func TestExecApplyError(t *testing.T)            // Apply sh -c 'echo boom >&2; exit 3' error contains "boom"
func TestExecQueryRunsInDryRun(t *testing.T)     // Exec{DryRun:true}.Query(echo hi) == "hi\n"
func TestLookBinFallsBackToSbin(t *testing.T)    // t.Setenv("PATH",""); executable "fakefw" in t.TempDir(); lookBin("fakefw", []string{dir}) == (dir+"/fakefw", true); lookBin("nope", []string{dir}) ok == false
func TestFakeRecords(t *testing.T)               // Query known key returns Out; unknown key errors; Apply appends to Applied
```

- [ ] **Step 3: Run `go test ./internal/runner/`**, expect FAIL (undefined symbols).
- [ ] **Step 4: Implement `runner.go` and `fake.go` per Interfaces.**
- [ ] **Step 5: Run `go test ./internal/runner/`**, expect PASS.
- [ ] **Step 6: Commit `feat(runner): argv command runner with dry-run, sudo and fake` and push.**

---

### Task 2: Rule language

**Files:**
- Create: `internal/firewall/rule.go`
- Test: `internal/firewall/rule_test.go`

**Interfaces:**
- Produces:
  - `type Action int` (`Allow`, `Deny`, `Reject`; `String()` gives `allow|deny|reject`)
  - `type Direction int` (`In`, `Out`; `String()` gives `in|out`)
  - `type Proto int` (`AnyProto`, `TCP`, `UDP`)
  - `type Family int` (`AnyFamily`, `IPv4`, `IPv6`)
  - `type PortRange struct{ Lo, Hi uint16 }` (single port: `Lo == Hi`)
  - `type Rule struct { Action Action; Dir Direction; From, To netip.Prefix; Ports []PortRange; Proto Proto }` (invalid prefix = any)
  - `func ParseRule(words []string) (Rule, error)`: `words[0]` is the action
  - `func (r Rule) String() string`: canonical `<action> <dir> [from X] [to Y] [port P] [proto p]`; host prefixes printed as bare address; ranges as `a-b`; lists joined by `,`
  - `func (r Rule) Family() Family`
  - `func (r Rule) L4() []string`: ports set and AnyProto gives `["tcp","udp"]`; TCP gives `["tcp"]`; UDP gives `["udp"]`; no ports and AnyProto gives `nil`
  - `func (r Rule) Covers(o Rule) bool`: same Dir and r matches every packet o matches (prefix containment, port superset, proto superset); ignores Action
  - `const MaxPortEntries = 15`

Grammar: keywords in any order, each at most once: `in|input|incoming`, `out|output|outgoing` (default `in`), `from ADDR`, `to ADDR`, `port PORTS`, `proto tcp|udp|any`. ADDR is `any`, an IP or a CIDR, normalized with `Masked()`. PORTS are comma separated `N`, `A-B` or `A:B`, each 1..65535 with A <= B.

- [ ] **Step 1: Write failing tests**

`TestParseRule` (table: words, canonical, L4, Family):
| words | String() | L4 | Family |
|---|---|---|---|
| `allow input from 1.1.1.1 port 53` | `allow in from 1.1.1.1 port 53` | tcp,udp | IPv4 |
| `deny from 10.0.0.5/8` | `deny in from 10.0.0.0/8` | nil | IPv4 |
| `reject out to 2001:db8::1 port 80,443,8000-8100 proto tcp` | same | tcp | IPv6 |
| `allow incoming port 8000:8100 proto udp` | `allow in port 8000-8100 proto udp` | udp | Any |
| `allow in proto tcp` | `allow in proto tcp` | tcp | Any |
| `allow from any to any` | `allow in` | nil | Any |

`TestParseRuleErrors` (words, error substring):
| words | error contains |
|---|---|
| `allow from 1.1.1.1 to ::1` | `same IP family` |
| `allow port 0` | `port` |
| `allow port 9-3` | `range` |
| `allow port 1,2,...,16` (16 entries) | `at most 15` |
| `allow port 1-2,3-4,...` (8 ranges) | `at most 15` |
| `allow on eth0` | `interface` |
| `allow from` | `missing value` |
| `allow in out` | `direction given twice` |
| `permit` | `allow, deny or reject` |
| `allow port ssh` | `number` |

`TestRuleRoundTrip`: every valid row: `ParseRule(strings.Fields(r.String()))` deep-equals `r`.

`TestCovers`:
| r | o | want |
|---|---|---|
| `allow in from 10.0.0.0/8` | `deny in from 10.0.0.5 port 22` | true |
| `allow in port 80` | `allow in port 80 proto tcp` | true |
| `allow in port 80 proto tcp` | `allow in port 80` | false |
| `allow in port 80,443` | `deny in port 443` | true |
| `allow in port 8000-8100` | `deny in port 8050` | true |
| `allow in port 80` | `allow out port 80` | false |

- [ ] **Step 2: Run `go test ./internal/firewall/ -run 'Rule|Covers'`**, expect FAIL.
- [ ] **Step 3: Implement `rule.go` per Interfaces.**
- [ ] **Step 4: Run the same tests**, expect PASS.
- [ ] **Step 5: Commit `feat(firewall): rule language parser and canonical form` and push.**

---

### Task 3: Host detection

**Files:**
- Create: `internal/detect/distro.go`, `internal/detect/facts.go`, `internal/detect/testdata/os-release/{arch,debian,ubuntu,rhel,rocky,alma,fedora}`
- Test: `internal/detect/distro_test.go`, `internal/detect/facts_test.go`

**Interfaces:**
- Consumes: `runner.Runner`, `runner.Fake` (Task 1)
- Produces:
  - `type Family string` with consts `Arch = "arch"`, `Debian = "debian"`, `RHEL = "rhel"`, `Unknown = "unknown"`
  - `type Distro struct { ID, Name string; Family Family }`; `func ParseOSRelease(content string) Distro`: check `ID` then each `ID_LIKE` token: `arch|archlinux` gives Arch, `debian|ubuntu` gives Debian, `rhel|fedora|centos` gives RHEL; `Name` from `PRETTY_NAME`
  - `type Facts struct { Distro Distro; Bins map[string]bool; UFWActive, Firewalld bool; FirewalldVersion, NftJSON string; IptDrops, IptSush, Problems []string }`
  - `var Probed = []string{"ufw","firewall-cmd","nft","iptables","ip6tables","iptables-legacy","ip6tables-legacy","iptables-nft","ip6tables-nft","netfilter-persistent","systemctl"}`
  - `func Gather(r runner.Runner, look func(string) bool, osRelease string) Facts`
  - `func IptablesDrops(save, chain string) bool`: true when `-P <chain> DROP` or any `-A <chain> ... -j DROP|REJECT`

Gather probes (each only when the binary exists; a failed Query appends `"<argv joined>: <err>"` to Problems): `ufw status` (active when it contains `Status: active`); `firewall-cmd --state` (running when trimmed output is `running`) and `firewall-cmd --version`; `nft -j list ruleset` into NftJSON; for iptables, use the suffixed variants (`iptables-legacy`, `iptables-nft` and their ip6 twins) that exist, plain `iptables`/`ip6tables` only when no suffixed one exists. Run `<bin> -S` and append bin to IptDrops when `IptablesDrops(out,"INPUT") || IptablesDrops(out,"OUTPUT")`, and to IptSush when the output has a `-N SUSH-INPUT` or `-N SUSH-OUTPUT` line.

- [ ] **Step 1: Capture real fixtures:** `for img in archlinux debian:trixie ubuntu:24.04 redhat/ubi9 rockylinux:9 almalinux:9 fedora:41; do docker run --rm $img cat /etc/os-release > ...; done` (file names as listed above).
- [ ] **Step 2: Write failing tests**
  - `TestParseOSRelease`: each fixture gives its expected Family (ubuntu gives Debian, rocky/alma/fedora give RHEL); inline `ID=gentoo` gives Unknown.
  - `TestIptablesDrops`: `"-P INPUT ACCEPT\n-A INPUT -j REJECT --reject-with icmp-host-prohibited"` gives true; `"-P INPUT DROP"` gives true; `"-P INPUT ACCEPT\n-A INPUT -p tcp --dport 22 -j ACCEPT"` gives false; `"-A OUTPUT -j DROP"` with chain INPUT gives false.
  - `TestGather`: look true for `ufw, nft, iptables-nft, ip6tables-nft`; Fake responses `ufw status` gives `"Status: active\n"`, `nft -j list ruleset` gives `{"nftables":[]}`, both `-S` give `"-P INPUT ACCEPT\n"`. Assert UFWActive, !Firewalld, NftJSON set, IptDrops empty, IptSush empty, Problems empty, and that no plain `iptables -S` was queried.
  - `TestGatherIptSush`: `iptables-nft -S` gives `"-P INPUT ACCEPT\n-N SUSH-INPUT\n-A INPUT -j SUSH-INPUT\n"`, so IptSush is `[iptables-nft]`.
  - `TestGatherRecordsProblems`: `ufw status` returns error `sudo: a password is required`; Problems contains `ufw status: sudo: a password is required`, UFWActive false.
- [ ] **Step 3: Run `go test ./internal/detect/`**, expect FAIL.
- [ ] **Step 4: Implement per Interfaces.**
- [ ] **Step 5: Run `go test ./internal/detect/`**, expect PASS.
- [ ] **Step 6: Commit `feat(detect): distro and firewall tool detection` and push.**

---

### Task 4: nft ruleset model

**Files:**
- Create: `internal/firewall/nftjson.go`, `internal/firewall/testdata/nft/{debian-stock,arch-stock,iptables-nft,two-droppers,sush-own}.json`, `test/fixtures/gen-nft.sh`
- Test: `internal/firewall/nftjson_test.go`

**Interfaces:**
- Produces:
  - `type NftChain struct { Family, Table, Name, Type, Hook, Policy string; Prio, Handle int }`
  - `type NftRule struct { Family, Table, Chain string; Handle int; Comment string; Expr []json.RawMessage }`
  - `type NftRuleset struct { Chains []NftChain; Rules []NftRule }`
  - `func ParseNftJSON(s string) (NftRuleset, error)`: `""` gives an empty ruleset, no error
  - `func (rs NftRuleset) RulesIn(family, table, chain string) []NftRule` (listing order)
  - `func (rs NftRuleset) HasChain(family, table, chain string) bool`
  - `func (rs NftRuleset) IptablesManaged(family, table string) bool`: family `ip`/`ip6` and the table has a chain named `INPUT`, `OUTPUT` or `FORWARD`
  - `func (rs NftRuleset) ForeignBaseChains(hook string) []NftChain`: type `filter`, that hook, not table `inet sush`, not iptables-managed
  - `func (rs NftRuleset) Drops(c NftChain) bool`: policy `drop` or any rule in the chain with a drop/reject verdict
  - `func (r NftRule) Verdict() string`: `accept|drop|reject|jump:<target>|""`
  - `func (r NftRule) IsCatchAll() bool`: verdict drop/reject and every other expr is `counter`, `limit`, `log`, or a `match` whose left side is `meta` key `pkttype`
  - `func CatchAllHandle(rules []NftRule) (int, bool)`: scan from the end skipping verdict-less rules; if the first verdict-bearing rule IsCatchAll, return its handle

- [ ] **Step 1: Write `test/fixtures/gen-nft.sh`** that regenerates every fixture with `docker run --rm --cap-add NET_ADMIN`: debian:trixie + nftables, `nft -f /etc/nftables.conf`; archlinux + nftables, same with Arch's stock file; debian:trixie + iptables, `iptables -A INPUT -p tcp --dport 22 -j ACCEPT; iptables -A INPUT -j REJECT`; two-droppers = Arch stock plus `nft add table inet other; nft add chain inet other input '{ type filter hook input priority 0; policy drop; }'`; sush-own = empty ruleset plus the own-table setup script written out under Task 5 "Behavior" (`add table inet sush` through `add rule inet sush input jump sush_in`). Each ends with `nft -j list ruleset`. Run it and commit the outputs.
- [ ] **Step 2: Write failing tests**
  - `TestArchStock`: `ForeignBaseChains("input")` is one chain `inet filter input`, Drops true; `CatchAllHandle(RulesIn("inet","filter","input"))` returns the handle of the rule whose Verdict is `reject`, and the rule after it has Verdict `""`.
  - `TestDebianStock`: one foreign input chain, Drops false, CatchAllHandle false.
  - `TestIptablesNft`: `IptablesManaged("ip","filter")` true; `ForeignBaseChains("input")` empty.
  - `TestTwoDroppers`: two foreign input chains, both Drops.
  - `TestSushOwnHidden`: sush-own gives `ForeignBaseChains("input")` empty; `HasChain("inet","sush","sush_in")` true; comments of RulesIn sush_in start with `sush-base`.
  - `TestIsCatchAllRejectsMatchingRule`: a rule with a `tcp dport 22` payload match and `drop` gives IsCatchAll false.
- [ ] **Step 3: Run `go test ./internal/firewall/ -run 'Stock|Iptables|Droppers|SushOwn|CatchAll'`**, expect FAIL.
- [ ] **Step 4: Implement `nftjson.go`.**
- [ ] **Step 5: Run the same tests**, expect PASS.
- [ ] **Step 6: Commit `feat(firewall): nft JSON ruleset model and fixtures` and push.**

---

### Task 5: Backend interface and nft backend

**Files:**
- Create: `internal/firewall/backend.go`, `internal/firewall/nft.go`, `internal/firewall/testdata/golden/nft/*.txt`, `internal/firewall/golden_test.go` (helper `golden(t, name, got)` with `-update` flag)
- Test: `internal/firewall/nft_test.go`

**Interfaces:**
- Consumes: Rule (Task 2), NftRuleset (Task 4), runner (Task 1), `detect.Family` (Task 3)
- Produces:
  - `type Policy int` (`PolicyAllow`, `PolicyDeny`)
  - `type Plan struct { Cmds []runner.Cmd; Warnings []string }`
  - ```go
    type Backend interface {
        Name() string
        Rules() (sush, foreign []Rule, err error)   // evaluation order
        Default(d Direction) (Policy, error)        // effective: deny if policy drops or a trailing catch-all exists
        Add(r Rule, temp bool) (Plan, error)
        Delete(r Rule, temp bool) (Plan, error)
        SetDefault(p Policy, d Direction, temp bool) (Plan, error)
        Persist() (Plan, error)                     // run after Add/Delete/SetDefault were applied, when !temp
        List() (string, error)                      // native listing text
    }
    ```
  - `func NewNft(r runner.Runner, distro detect.Family, hasSystemctl bool) *Nft`

Behavior (each method Queries `nft -j list ruleset` fresh):
- Location per hook (`input` for In, `output` for Out): a table that already holds the sush chain (`sush_in`/`sush_out`) is used as is. Otherwise count foreign base chains that Drop. More than one gives error `N rulesets drop traffic on the <hook> hook: <family table chain, ...>; pick one with --backend`. Exactly one gives host mode in that chain's table. Zero gives own table `inet sush`.
- Missing pieces are emitted first in one `nft -f -` script, then the rule. Own mode setup for In (Out mirrors with `sush_out`, `oif lo`, base chain `output`):
  ```
  add table inet sush
  add chain inet sush sush_in
  add rule inet sush sush_in ct state established,related accept comment "sush-base"
  add rule inet sush sush_in iif lo accept comment "sush-base"
  add rule inet sush sush_in meta l4proto { icmp, ipv6-icmp } accept comment "sush-base"
  add chain inet sush input { type filter hook input priority 10; policy accept; }
  add rule inet sush input jump sush_in
  ```
  Host mode: same `add chain` plus base rules in the host table; jump is `insert rule <f> <t> <chain> position <H> jump sush_in` when `CatchAllHandle` gives H, else `add rule <f> <t> <chain> jump sush_in`. Skip the jump if the chain already has a `jump:sush_in` rule.
- Rule line: `add rule <f> <t> sush_in <matches> <verdict> comment "sush: <canonical>"`. Matches: `ip|ip6 saddr X`, `ip|ip6 daddr Y`, then ports/proto: one proto with ports gives `tcp dport P`; tcp+udp with ports gives `meta l4proto { tcp, udp } th dport P`; proto without ports gives `meta l4proto tcp`. P is `53`, `8000-8100` or `{ 80, 443, 8000-8100 }`. Verdicts: `accept|drop|reject`. If host table family is `ip` and the rule is IPv6, error `table ip <t> only sees IPv4`. If the rule is AnyFamily, warn that it applies to IPv4 only.
- Delete: find rules in `sush_in`/`sush_out` with comment `sush: <canonical>`, emit `nft delete rule <f> <t> <chain> handle <N>` per match; none gives error `no sush rule "<canonical>"`.
- Rules: comments `sush: ...` parsed with ParseRule in chain order (in then out); foreign nil.
- Default: policy of the location's base chain, or deny if CatchAllHandle finds one. With no chain at all, PolicyAllow.
- SetDefault: setup if missing, then `chain <f> <t> <base> { policy drop; }` (or `accept`) in the same script.
- List: Query `nft list ruleset`.
- `temp` has no effect on nft commands (it only skips Persist, Task 6).

- [ ] **Step 1: Write failing tests** (Fake responses use Task 4 fixtures; compare `Plan.Cmds[i].String()` with goldens):
  - `TestNftAddOwnTableFresh`: empty ruleset, `allow in from 1.1.1.1 port 53` gives golden `add-own-fresh.txt` = the setup above plus `add rule inet sush sush_in ip saddr 1.1.1.1 meta l4proto { tcp, udp } th dport 53 accept comment "sush: allow in from 1.1.1.1 port 53"`, wrapped as `nft -f - <<'EOF' ... EOF`.
  - `TestNftAddArchHost`: arch-stock gives golden `add-arch-host.txt` containing `add chain inet filter sush_in` and `insert rule inet filter input position <H> jump sush_in` with H from the fixture.
  - `TestNftAddExistingSetup`: sush-own gives a script with exactly one line (the rule).
  - `TestNftMatches` (rule, rendered tail): `deny in port 22 proto tcp` gives `tcp dport 22 drop`; `reject out to 2001:db8::/32 port 80,443` gives `ip6 daddr 2001:db8::/32 meta l4proto { tcp, udp } th dport { 80, 443 } reject`; `allow in proto udp` gives `meta l4proto udp accept`; `allow in port 8000-8100 proto tcp` gives `tcp dport 8000-8100 accept`.
  - `TestNftDelete`: sush-own plus a rule (comment `sush: allow in port 80`, handle 12, inline JSON) gives `nft delete rule inet sush sush_in handle 12`; `deny in port 81` gives error containing `no sush rule`.
  - `TestNftRules`: same fixture gives sush `[allow in port 80]`, base rules excluded.
  - `TestNftDefault`: sush-own gives PolicyAllow for In; arch-stock gives PolicyDeny.
  - `TestNftSetDefault`: sush-own, deny In gives script line `chain inet sush input { policy drop; }`; arch-stock gives `chain inet filter input { policy drop; }`.
  - `TestNftTwoDroppers`: Add gives error containing `2 rulesets drop traffic` and both `inet filter input` and `inet other input`.
- [ ] **Step 2: Run `go test ./internal/firewall/ -run Nft`**, expect FAIL.
- [ ] **Step 3: Implement `backend.go` and `nft.go`; create goldens with `go test ./internal/firewall/ -run Nft -update`, then read each golden and check it against the strings above.**
- [ ] **Step 4: Run `go test ./internal/firewall/ -run Nft`**, expect PASS.
- [ ] **Step 5: Commit `feat(firewall): nft backend` and push.**

---

### Task 6: nft persistence

**Files:**
- Modify: `internal/firewall/nft.go` (add `Persist`)
- Test: `internal/firewall/nft_persist_test.go`

**Interfaces:**
- Consumes: `Nft`, `Plan` (Task 5)
- Produces: `func (n *Nft) Persist() (Plan, error)`; `func nftConfPath(f detect.Family) (string, bool)`: Arch/Debian give `/etc/nftables.conf`, RHEL gives `/etc/sysconfig/nftables.conf`, Unknown gives false

Persist: tables to snapshot = `inet sush` if present plus every table holding a `sush_in`/`sush_out` chain. For each, Query `nft -s list table <f> <t>`. Plan.Cmds, in order:
1. `mkdir -p /etc/sush`
2. `tee /etc/sush/sush.nft` with Stdin: `#!/usr/sbin/nft -f\n# Managed by sush. Regenerated after every change made with firewall.\n` then per table `table <f> <t>\ndelete table <f> <t>\n<listing>`
3. Query `cat <conf>`. If it lacks `include "/etc/sush/sush.nft"`: `tee -a <conf>` with Stdin `\n# added by sush\ninclude "/etc/sush/sush.nft"\n`
4. `systemctl enable nftables` with `Optional: true`, only when hasSystemctl

Unknown distro: empty Plan plus warning `unknown distro: rules are active now but will not survive a reboot`.

- [ ] **Step 1: Write failing tests**
  - `TestNftPersistDebian`: Fake with sush-own ruleset, `nft -s list table inet sush` gives `"table inet sush {\n}\n"`, `cat /etc/nftables.conf` gives `"#!/usr/sbin/nft -f\nflush ruleset\n"`. Cmd argv in order: `mkdir -p /etc/sush`; `tee /etc/sush/sush.nft` (Stdin starts with `#!/usr/sbin/nft -f` and contains `delete table inet sush`); `tee -a /etc/nftables.conf` (Stdin contains `include "/etc/sush/sush.nft"`); `systemctl enable nftables` with Optional true.
  - `TestNftPersistIncludeIdempotent`: cat already contains the include line, so there's no `tee -a`.
  - `TestNftPersistRHELPath`: RHEL distro queries `cat /etc/sysconfig/nftables.conf`.
  - `TestNftPersistHostTable`: arch-stock plus a sush_in chain snapshots `inet filter` (Stdin contains `delete table inet filter`).
- [ ] **Step 2: Run `go test ./internal/firewall/ -run NftPersist`**, expect FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run it**, expect PASS.
- [ ] **Step 5: Commit `feat(firewall): nft persistence via /etc/sush/sush.nft include` and push.**

---

### Task 7: iptables backend

**Files:**
- Create: `internal/firewall/iptables.go`, goldens under `testdata/golden/iptables/`
- Test: `internal/firewall/iptables_test.go`

**Interfaces:**
- Consumes: Backend, Plan (Task 5); Rule (Task 2)
- Produces: `func NewIptables(r runner.Runner, v4, v6 string, distro detect.Family, bins map[string]bool) *Iptables` (v4/v6 are binary names such as `iptables-legacy`)

Behavior:
- Family routing: IPv4 rule uses v4 only, IPv6 uses v6 only, AnyFamily uses both. Chain `SUSH-INPUT` (In) / `SUSH-OUTPUT` (Out) under parent `INPUT`/`OUTPUT`.
- Setup when Query `<bin> -S SUSH-INPUT` errors: `<bin> -N SUSH-INPUT`, then base rules each with `-m comment --comment sush-base -j ACCEPT`: `-m conntrack --ctstate ESTABLISHED,RELATED`, `-i lo` (Out: `-o lo`), `-p icmp` (v6: `-p ipv6-icmp`).
- Jump, when Query `<bin> -S INPUT` lacks `-j SUSH-INPUT`: among `-A INPUT` lines, if the last one with a `-j` target is DROP/REJECT and has none of `-s -d -p --dport -i -o --ctstate --state`, use `<bin> -I INPUT <its 1-based index> -j SUSH-INPUT`, else `<bin> -A INPUT -j SUSH-INPUT`.
- Rule: `<bin> -A SUSH-INPUT [-s X] [-d Y]` then per L4 proto `-p <p>` with ports `--dport 53` | `--dport 8000:8100` | `-m multiport --dports 80,443,8000:8100`, then `-m comment --comment "sush: <canonical>" -j ACCEPT|DROP|REJECT`. Rules without L4 make one command with no `-p`.
- Delete: same argv with `-D`, after checking presence via Rules (else `no sush rule` error).
- Rules: Query `-S SUSH-INPUT` and `-S SUSH-OUTPUT` on v4 then v6 (errors give empty); extract `--comment "sush: ..."` (quotes optional), ParseRule, dedupe by canonical keeping first position.
- Default: `-P INPUT DROP` or trailing catch-all gives PolicyDeny. SetDefault: `<bin> -P INPUT|OUTPUT DROP|ACCEPT` on both binaries.
- Persist by distro, using save binary `<bin>-save`:
  - Debian: `netfilter-persistent save` if `bins["netfilter-persistent"]`, else warning `install iptables-persistent to keep these rules after reboot`.
  - RHEL: if Query `test -f /etc/sysconfig/iptables-config` succeeds, Query `<v4>-save` then `tee /etc/sysconfig/iptables` (Stdin = output), same for v6 into `/etc/sysconfig/ip6tables`; else warning `install iptables-services ...`.
  - Arch: `tee /etc/iptables/iptables.rules` and `ip6tables.rules` from save output, then `systemctl enable iptables ip6tables` (Optional).
- List: Query `<v4> -S` and `<v6> -S`, concatenated under headers.

- [ ] **Step 1: Write failing tests**
  - `TestIptablesAddFresh`: `-S SUSH-INPUT` errors, `-S INPUT` gives `"-P INPUT ACCEPT\n"`; `allow in from 1.1.1.1 port 53` with v4 `iptables` gives golden: `-N`, 3 base rules, `iptables -A INPUT -j SUSH-INPUT`, then `iptables -A SUSH-INPUT -s 1.1.1.1/32 -p tcp --dport 53 -m comment --comment 'sush: allow in from 1.1.1.1 port 53' -j ACCEPT` and the udp twin. No ip6tables commands.
  - `TestIptablesJumpBeforeReject`: `-S INPUT` gives `"-P INPUT ACCEPT\n-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n-A INPUT -j REJECT --reject-with icmp-port-unreachable\n"`, so the jump is `iptables -I INPUT 2 -j SUSH-INPUT`.
  - `TestIptablesMultiport`: `deny in port 80,443,8000-8100 proto tcp` gives `-p tcp -m multiport --dports 80,443,8000:8100`.
  - `TestIptablesAnyFamilyUsesBoth`: `deny in port 23` gives commands for both `iptables` and `ip6tables`.
  - `TestIptablesRules`: `-S SUSH-INPUT` with tcp+udp lines for one rule plus a sush-base line gives sush `[allow in from 1.1.1.1 port 53]`.
  - `TestIptablesDelete`: gives `-D` argv equal to the add argv with `-A` swapped.
  - `TestIptablesPersist` (table over distro): Debian with netfilter-persistent gives `netfilter-persistent save`; Debian without gives a warning containing `iptables-persistent`; RHEL gives `tee /etc/sysconfig/iptables`; Arch gives `tee /etc/iptables/iptables.rules` plus Optional `systemctl enable iptables ip6tables`.
- [ ] **Step 2: Run `go test ./internal/firewall/ -run Iptables`**, expect FAIL.
- [ ] **Step 3: Implement; generate goldens with `-update` and read them.**
- [ ] **Step 4: Run it**, expect PASS.
- [ ] **Step 5: Commit `feat(firewall): iptables backend with persistence` and push.**

---

### Task 8: ufw backend

**Files:**
- Create: `internal/firewall/ufw.go`, goldens under `testdata/golden/ufw/`
- Test: `internal/firewall/ufw_test.go`

**Interfaces:**
- Consumes: Backend, Plan, Rule
- Produces: `func NewUFW(r runner.Runner, active bool) *UFW`; `func ufwToWords(line string) ([]string, bool)` (ufw `show added` line to sush words)

Behavior:
- Add argv: `ufw <action> <in|out> [proto <p>] from <X|any> to <Y|any> [port <P>] comment "sush: <canonical>"`, with P as `53`, `80,443`, `8000:8100`. When proto is Any and ports are a list or contain a range, split into a `proto tcp` and a `proto udp` command (ufw requires a protocol there).
- `temp` true on Add, Delete or SetDefault gives error `ufw has no runtime-only rules; drop --temp`.
- Delete: `ufw delete` + the Add argv without the `comment` pair.
- Rules: Query `ufw show added`; lines starting `ufw `; a line containing `comment 'sush: ` goes to sush (ParseRule on the comment text, deduped); others go through `ufwToWords` then ParseRule into foreign (skip on failure). `ufwToWords` strips `ufw`, rewrites `N[/proto]` and `a,b/proto` short forms into `port ... [proto ...]`, and rejects `on`, `limit`, `route` and app names.
- Default: inactive gives PolicyAllow; else Query `ufw status verbose` and match `Default: (\w+) \(incoming\), (\w+) \(outgoing\)`; `deny`/`reject` give PolicyDeny.
- SetDefault: `ufw default deny|allow incoming|outgoing`, then `ufw --force enable` when deny and inactive.
- Persist: empty Plan. List: Query `ufw status numbered`.

- [ ] **Step 1: Pin the syntax in a container before writing goldens.** In `debian:trixie` with ufw and `--cap-add NET_ADMIN`, run: `ufw --force enable; ufw allow in from 1.1.1.1 to any port 53 comment 'x'; ufw deny out proto tcp from any to 10.0.0.0/8 port 80,443 comment 'y'; ufw reject in proto tcp from any to any comment 'z'; ufw show added; ufw delete allow in from 1.1.1.1 to any port 53; ufw status`. Expected: each add prints `Rule added`, the delete removes the commented rule. If delete-without-comment does not match, switch Delete to keep the comment pair and note it in the test name. Save the `show added` output as `testdata/ufw/show-added.txt`.
- [ ] **Step 2: Write failing tests**
  - `TestUFWAdd` goldens: `allow in from 1.1.1.1 port 53` gives `ufw allow in from 1.1.1.1 to any port 53 comment 'sush: allow in from 1.1.1.1 port 53'`; `deny out to 10.0.0.0/8 port 80,443` gives two commands with `proto tcp` / `proto udp` and `to 10.0.0.0/8 port 80,443`; `reject in proto tcp` gives `ufw reject in proto tcp from any to any comment 'sush: reject in proto tcp'`.
  - `TestUFWTempRefused`: error contains `runtime-only`.
  - `TestUFWRules`: show-added text `ufw allow 80`, `ufw allow 22/tcp`, `ufw allow from 1.2.3.4`, `ufw allow OpenSSH`, and one sush line gives foreign canonicals `[allow in port 80, allow in port 22 proto tcp, allow in from 1.2.3.4]` and sush `[allow in from 1.1.1.1 port 53]`.
  - `TestUFWDefault`: inactive gives Allow; `Default: deny (incoming), allow (outgoing), disabled (routed)` gives Deny for In, Allow for Out.
  - `TestUFWSetDefaultEnables`: inactive plus deny In gives `ufw default deny incoming`, then `ufw --force enable`.
  - `TestUFWDelete`: argv `ufw delete allow in from 1.1.1.1 to any port 53` (or the Step 1 outcome).
- [ ] **Step 3: Run `go test ./internal/firewall/ -run UFW`**, expect FAIL.
- [ ] **Step 4: Implement; generate goldens with `-update` and read them.**
- [ ] **Step 5: Run it**, expect PASS.
- [ ] **Step 6: Commit `feat(firewall): ufw backend` and push.**

---

### Task 9: firewalld backend

**Files:**
- Create: `internal/firewall/firewalld.go`, goldens under `testdata/golden/firewalld/`
- Test: `internal/firewall/firewalld_test.go`

**Interfaces:**
- Consumes: Backend, Plan, Rule
- Produces: `func NewFirewalld(r runner.Runner, version string) *Firewalld`; `func renderRich(r Rule, prio int) []string`; `func parseRich(s string) (Rule, int, bool)`; `func groupRich(rules []string) []Rule` (sush range only, ordered by priority); `func nextPriority(list string) int`

Behavior:
- `renderRich`: one string per (L4 proto x port entry), a single string when there are no ports: `rule` + ` family="ipv4|ipv6"` (only when an address is set) + ` priority="N"` + ` source address="X"` + ` destination address="Y"` + (` port port="53" protocol="tcp"` | ` protocol value="tcp"`) + ` accept|drop|reject`. Ranges render as `8000-8100`.
- `parseRich` reads the attributes order-independently via regex and the final action word. `groupRich` merges same-priority entries (protos {tcp,udp} with ports gives AnyProto; ports united in first-seen order).
- Target: In uses `--zone <Query firewall-cmd --get-default-zone>`; Out uses `--policy sush-out`.
- Out needs version >= 0.9 (parse `major.minor`), else error `outbound rules need firewalld 0.9 or newer (found X)`. If Query `firewall-cmd --permanent --get-policies` lacks `sush-out`, prepend `firewall-cmd --permanent --new-policy sush-out`, `... --policy sush-out --add-ingress-zone HOST`, `... --add-egress-zone ANY`, `firewall-cmd --reload`.
- Add: prio = `nextPriority(Query firewall-cmd <target> --list-rich-rules)` (errors count as empty): highest priority within 1000..32000 plus 1, else 1000. Per rich string: `firewall-cmd <target> --add-rich-rule <s>` and, unless temp, `firewall-cmd --permanent <target> --add-rich-rule <s>`.
- Delete: runtime list, then the group whose Rule.String() equals canonical gives `--remove-rich-rule` for each listed string; unless temp, the same against `--permanent` list. Nothing matched gives `no sush rule` error.
- Default: In from Query `firewall-cmd --permanent --zone <z> --get-target`: `ACCEPT` gives Allow, anything else Deny. Out: missing policy or target `CONTINUE`/`ACCEPT` gives Allow, else Deny.
- SetDefault: temp gives error `firewalld changes the default policy only permanently; drop --temp`. In: `firewall-cmd --permanent --zone <z> --set-target DROP|ACCEPT`; Out: ensure policy, `--permanent --policy sush-out --set-target DROP|CONTINUE`; then `firewall-cmd --reload` with warning `firewalld reload drops rules added with --temp`.
- Persist: empty Plan. List: Query `firewall-cmd --list-all`, plus `firewall-cmd --policy sush-out --list-all` when the policy exists.

- [ ] **Step 1: Write failing tests**
  - `TestRenderRich`: `allow in from 1.1.1.1 port 53` at 1000 gives `rule family="ipv4" priority="1000" source address="1.1.1.1" port port="53" protocol="tcp" accept` and the udp twin; `deny in port 80,443 proto tcp` gives two strings (80, 443), no family; `reject out to 2001:db8::/32` gives `rule family="ipv6" priority="1000" destination address="2001:db8::/32" reject`; `allow in proto udp` gives `... protocol value="udp" accept`.
  - `TestRichRoundTrip`: for each Task 2 valid rule, `groupRich(renderRich(r, 1005))` gives `[r]`.
  - `TestNextPriority`: list with priorities `5`, `-10`, `1003` gives 1004; empty gives 1000.
  - `TestFirewalldAddTemp`: temp has no `--permanent` commands; non-temp has both, permanent after runtime.
  - `TestFirewalldOutCreatesPolicy`: get-policies lacks sush-out, so the 4 setup commands come first.
  - `TestFirewalldOldVersion`: version `0.8.2`, Out rule gives error containing `0.9`.
  - `TestFirewalldDelete`: runtime and permanent lists contain the rendered strings, giving `--remove-rich-rule` for both.
  - `TestFirewalldSetDefaultTemp`: error contains `only permanently`.
- [ ] **Step 2: Run `go test ./internal/firewall/ -run 'Rich|Priority|Firewalld'`**, expect FAIL.
- [ ] **Step 3: Implement; generate goldens and read them.**
- [ ] **Step 4: Run it**, expect PASS.
- [ ] **Step 5: Commit `feat(firewall): firewalld backend with rich-rule priorities` and push.**

---

### Task 10: Config and backend selection

**Files:**
- Create: `internal/config/config.go`, `internal/firewall/select.go`
- Test: `internal/config/config_test.go`, `internal/firewall/select_test.go`

**Interfaces:**
- Consumes: Facts (Task 3), NftRuleset (Task 4), the four constructors (Tasks 5, 7, 8, 9)
- Produces:
  - `type config.Config struct { Backend string }`; `func config.Load(path string) (Config, []string, error)`: missing file gives `{Backend: "auto"}`; lines `key = value` (spaces optional), `#` comments; `var config.BackendValues = []string{"auto","ask","ufw","firewalld","nft","iptables"}`
  - `type Candidate struct { Name, State string }` (State: `active`, `drops traffic`, `installed`)
  - `type Choice struct { Name, Why string; Warnings []string }`
  - `func Candidates(f detect.Facts, rs NftRuleset) []Candidate`
  - `func Auto(f detect.Facts, rs NftRuleset) (Choice, error)`
  - `func Choose(mode string, f detect.Facts, rs NftRuleset, ask func([]Candidate, Choice) (string, error)) (Choice, error)`
  - `func NewBackend(name string, f detect.Facts, r runner.Runner) (Backend, error)`

Auto order (spec "Auto order refinement"):
1. ufw active and firewalld running: error `ufw and firewalld are both active; pick one with --backend`.
2. ufw active: `ufw`, why `ufw is active`. 3. firewalld running: `firewalld`, why `firewalld is running`.
4. Sticky: nft ruleset has table `inet sush` or any `sush_in`/`sush_out` chain gives `nft`, why `sush rules already live in nftables`; else a non-empty IptSush gives `iptables`, why `sush rules already live in iptables (<variant>)`. Every dropper (as in 5) outside the sticky backend adds warning `other rulesets also drop traffic: <names>. Their drops apply no matter what sush allows`. Neither switches nor refuses.
5. Droppers = distinct iptables variant families in `IptDrops` (`iptables-legacy` and `ip6tables-legacy` count as one, `-nft` likewise, plain likewise) plus distinct tables among `ForeignBaseChains("input"|"output")` that Drop. More than one gives error `N rulesets drop traffic: <names>; pick one with --backend`.
6. An iptables dropper gives `iptables`, why `existing iptables ruleset (<variant>) drops traffic`.
7. `nft` binary gives `nft`, why `nftables available, no firewall manager active`.
8. Any iptables binary gives `iptables`, why `only iptables available`.
9. Otherwise error `no firewall tool found (need nft, iptables, ufw or firewalld)`.

Forced mode (a backend name): the binary must exist (firewalld must also be running), else an error. Forced `nft`/`iptables` while ufw is active or firewalld is running adds warning `<manager> is active; rules added through <name> may be overridden by it`. `ask` calls the callback with Candidates and the Auto choice (Auto error means there's no default) and validates the answer is a candidate. NewBackend for iptables: variants from IptSush if any, else IptDrops, else plain `iptables`/`ip6tables` if present, else `-nft`, else `-legacy`.

- [ ] **Step 1: Write failing tests**
  - `TestConfigLoad`: missing gives auto; `"backend = ask\n# c\n"` gives ask; `"backend=nft"` gives nft; `"backend = pf"` gives an error containing `auto, ask, ufw, firewalld, nft, iptables`; `"color = red"` gives warning `unknown key "color"`.
  - `TestAuto` table: ufw active gives ufw; firewalld gives firewalld; both give an error containing `both active`; IptDrops `[iptables-legacy]` with debian-stock gives iptables and why containing `iptables-legacy`; arch-stock with no drops gives nft; IptDrops `[iptables-legacy]` with arch-stock gives an error containing `2 rulesets`; IptDrops `[iptables-nft, ip6tables-nft]` with debian-stock gives iptables (one family, not 2); only `iptables` bin gives iptables; nothing gives an error containing `no firewall tool`; sush-own with IptDrops `[iptables-nft]` gives nft with a warning containing `iptables-nft`; IptSush `[iptables-legacy]` with arch-stock gives iptables (no error) with a warning containing `inet filter`.
  - `TestChooseForcedWarns`: mode nft with ufw active gives a warning containing `ufw is active`.
  - `TestChooseForcedMissing`: mode firewalld without firewall-cmd gives an error.
  - `TestChooseAsk`: callback sees candidates including `nft`, default Name `nft`; returns `iptables`, giving Choice `iptables`; returning `pf` gives an error.
  - `TestNewBackendIptablesVariant`: IptDrops `[iptables-legacy, ip6tables-legacy]` gives an `*Iptables` with v4 `iptables-legacy`, v6 `ip6tables-legacy`.
- [ ] **Step 2: Run `go test ./internal/config/ ./internal/firewall/ -run 'Config|Auto|Choose|NewBackend'`**, expect FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run it**, expect PASS.
- [ ] **Step 5: Commit `feat: config knob and backend selection` and push.**

---

### Task 11: SSH guard and shadow detection

**Files:**
- Create: `internal/firewall/guard.go`
- Test: `internal/firewall/guard_test.go`

**Interfaces:**
- Consumes: Rule, Policy
- Produces:
  - `type Session struct { Client, Server netip.Addr; Port uint16 }`
  - `func SessionFromEnv(getenv func(string) string) (Session, bool)`: parses `SSH_CONNECTION` = `client cport server sport`
  - `type Verdict int` (`Allowed`, `Dropped`, `Unknown`)
  - `func Simulate(rules []Rule, def Policy, defKnown bool, s Session) Verdict`: first In rule matching a tcp packet from s.Client to s.Server port s.Port wins (allow gives Allowed, deny/reject give Dropped); with no match, the default decides; an unknown default gives Unknown
  - `func SessionRule(s Session) Rule`: `allow in from <client> port <port> proto tcp`
  - `func Shadowing(earlier []Rule, r Rule) (Rule, bool)`: first earlier rule that `Covers(r)`

- [ ] **Step 1: Write failing tests**
  - `TestSessionFromEnv`: `"203.0.113.7 51234 192.0.2.10 22"` gives client 203.0.113.7, server 192.0.2.10, port 22; `""` and `"garbage"` give false.
  - `TestSimulate`: rules `[deny in from 10.0.0.0/8, allow in port 22 proto tcp]` with client 10.0.0.5 gives Dropped, with client 203.0.113.7 gives Allowed; no rules with Deny gives Dropped; no rules with Allow gives Allowed; defKnown false gives Unknown; `allow in port 22 proto udp` alone with Deny gives Dropped; `allow in to 192.0.2.99 port 22` alone with Deny gives Dropped.
  - `TestSessionRule`: String() is `allow in from 203.0.113.7 port 22 proto tcp`.
  - `TestShadowing`: earlier `[allow in port 80]`, new `deny in from 5.5.5.5 port 80` gives `allow in port 80`, true; new `deny in port 81` gives false.
- [ ] **Step 2: Run `go test ./internal/firewall/ -run 'Session|Simulate|Shadow'`**, expect FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run it**, expect PASS.
- [ ] **Step 5: Commit `feat(firewall): SSH lockout guard and shadow detection` and push.**

---

### Task 12: firewall command, CLI dispatch, main

**Files:**
- Create: `internal/firewall/command.go`, `internal/cli/cli.go`, `cmd/sush/main.go`
- Test: `internal/firewall/command_test.go` (with an in-test `fakeBackend` recording calls), `internal/cli/cli_test.go`

**Interfaces:**
- Consumes: everything above
- Produces:
  - `type Options struct { DryRun, Temp, Yes bool; Backend string }`
  - `type Env struct { Runner runner.Runner; Facts detect.Facts; Config config.Config; Getenv func(string) string; In io.Reader; Out, Err io.Writer; Interactive bool; NewBackend func(name string) (Backend, error) }`
  - `func Run(args []string, o Options, e Env) int` (args after `firewall`)
  - `func cli.Main(argv []string, stdin io.Reader, stdout, stderr io.Writer) int`
  - `func cli.SplitGlobalFlags(args []string) (firewall.Options, []string, error)`: `--dry-run`, `--temp`, `--yes`, `--backend X`, `--backend=X` anywhere; other `--x` gives an error
  - `var cli.Version = "dev"`

Run flow:
- Subcommands: `allow|deny|reject` (add), `delete`, `default`, `list`, `status`, `help`. Empty args or an unknown word print usage to Err and exit 2; `help` prints usage to Out, exit 0.
- Backend: mode = `o.Backend` if set, else `e.Config.Backend`. `ask` without Interactive gives exit 1 `backend = ask needs a terminal; use --backend`; with Interactive, print numbered candidates and read a number (empty means the auto default). Print header `distro: <family> · backend: <name> (<why>)` and Choice warnings as `warning: ...` on Err.
- add: ParseRule (error gives exit 2). Duplicate canonical in sush rules prints `already present: <canonical>` and exits 0. Shadowing over `foreign + sush` gives warning `this rule never matches: earlier rule "<x>" already covers it`. Allow when `Default(dir)` is PolicyAllow gives warning `nothing is blocking <dir>bound traffic, so this allow changes nothing until you run: firewall default deny <dir>`. Then guard, Add, apply, Persist unless Temp.
- delete: canonical must be in sush rules, else exit 1 `no sush rule "<canonical>" (see firewall list)`. Guard when deleting an `allow in`.
- default: words `deny|allow` + direction synonym, else exit 2. Guard for `deny in`.
- Guard (only when SessionFromEnv ok and the change touches inbound): simulate the after-state over `foreign + sush'` with the new default; on Dropped/Unknown print `this change may lock out your SSH session from <client> (port <p>)`. With Yes, first Add+apply `SessionRule` (unless already present). Not Interactive gives exit 1 `refusing without a terminal; re-run with --yes to add "<session rule>" first`. Interactive: `Add "<session rule>" first? [Y/n] ` (yes or empty adds it), on `n` ask `Continue anyway? [y/N] ` (anything but y gives exit 1 `aborted`).
- Apply: every Plan cmd through `e.Runner.Apply`; an error on an Optional cmd becomes a warning, any other error stops with exit 1. Plan warnings print as `warning: ...`. End with `ok` or, in DryRun, `dry run: nothing changed`.
- list: header, `sush rules:` numbered canonicals (in then out), then `--- native (<name>) ---` and `List()` output.
- status: `distro: <Name> (<family>)`, `candidates:` one per line `  <name>: <state>`, `backend: <name> (<why>)` or `backend: none (<error>)`, `default in: deny|allow`, `default out: ...`, and each Facts.Problems as `warning: ...`. Exit 0 even when selection fails.

cli.Main: `filepath.Base(argv[0]) == "firewall"` prepends `firewall`. Then SplitGlobalFlags; no args opens the shell (Task 13; until then print usage and exit 2); `firewall` goes to firewall.Run; `--version|version` prints `sush <Version>`; `help|-h|--help` prints usage; anything else exits 2 with `unknown command "<x>"; sush knows: firewall`. Wiring: `runner.Exec{DryRun, Sudo: os.Geteuid() != 0, Out: stdout}`; when Sudo and Interactive, run `sudo -v` once with stdio attached before gathering Facts (on failure continue, Problems will explain); Interactive = stdin is a char device; config path from `SUSH_CONFIG` or `/etc/sush/config`; Facts via `detect.Gather(exec, func(n string) bool { _, ok := runner.LookBin(n); return ok }, <contents of /etc/os-release>)`. `cmd/sush/main.go`: `os.Exit(cli.Main(os.Args, os.Stdin, os.Stdout, os.Stderr))`.

- [ ] **Step 1: Write failing tests** (fakeBackend has configurable Rules/Default/Add results and records calls; runner is `runner.Fake`):
  - `TestRunAddApplies`: Add returns Plan with `echo x`; Fake.Applied has `echo x`; Out contains `backend: fake` and `ok`; Persist called once.
  - `TestRunTempSkipsPersist`: `Options{Temp:true}` means Persist is not called.
  - `TestRunDuplicateIsNoop`: sush rules `[allow in port 80]`, args `allow in port 80`: Add not called, Out contains `already present: allow in port 80`, exit 0.
  - `TestRunAllowWarnsWhenNothingDrops`: Default(In) gives Allow, so Err contains `nothing is blocking inbound traffic`.
  - `TestRunShadowWarning`: foreign `[allow in port 80]`, args `deny in from 5.5.5.5 port 80`: Err contains `never matches` and `allow in port 80`.
  - `TestRunGuardNonInteractiveRefuses`: Getenv `SSH_CONNECTION=203.0.113.7 5 192.0.2.10 22`, Default Deny, sush `[allow in from 203.0.113.0/24 port 22 proto tcp]`, args `delete allow in from 203.0.113.0/24 port 22 proto tcp`, Interactive false: exit 1, Err contains `--yes`, Fake.Applied empty.
  - `TestRunGuardYesAddsSessionRuleFirst`: same with Yes: first Add call is `allow in from 203.0.113.7 port 22 proto tcp`, then Delete.
  - `TestRunGuardPromptAccept`: Interactive, In `"y\n"`: same calls as Yes.
  - `TestRunDeleteMissing`: exit 1, Err contains `no sush rule`.
  - `TestRunAskNonInteractive`: Config ask, Interactive false: exit 1, Err contains `needs a terminal`.
  - `TestRunUsage`: args `frobnicate` gives exit 2.
  - `TestRunOptionalFailureWarns`: Plan cmd Optional with Fake.FailApply: exit 0, Err contains `warning:`.
  - `TestSplitGlobalFlags`: `firewall allow --dry-run port 80 --backend nft` gives DryRun, Backend nft, rest `firewall allow port 80`; `--backend` at the end gives an error; `--bogus` gives an error; `--backend=ufw` works.
  - `TestMainArgv0`: `Main([]string{"/usr/local/bin/firewall","help"}, ...)` gives exit 0 with usage containing `firewall allow|deny|reject`; `Main([]string{"sush","nope"})` gives 2; `Main([]string{"sush","--version"})` prints `sush dev`.
- [ ] **Step 2: Run `go test ./internal/firewall/ ./internal/cli/ -run 'Run|Split|Main'`**, expect FAIL.
- [ ] **Step 3: Implement `command.go`, `cli.go`, `main.go`.**
- [ ] **Step 4: Run `go test ./...`**, expect PASS. Then `go build -o bin/sush ./cmd/sush && bin/sush firewall --dry-run status` on the host prints `distro: debian` and either a backend or a clear `warning:` about root access (no host changes possible: status only queries).
- [ ] **Step 5: Commit `feat: firewall command and CLI` and push.**

---

### Task 13: Shell mode

**Files:**
- Create: `internal/shell/shell.go`, `internal/shell/complete.go`
- Modify: `internal/cli/cli.go` (no args opens the shell)
- Test: `internal/shell/shell_test.go`, `internal/shell/complete_test.go`

**Interfaces:**
- Consumes: `cli` dispatch into `firewall.Run`
- Produces:
  - `type Shell struct { Dispatch func(args []string) int; Families []string; In io.Reader; Out, Err io.Writer; Getenv func(string) string }`
  - `func (s *Shell) Line(line string) (exit bool, code int)`
  - `func Run(s *Shell, interactive bool) int`: interactive uses readline (`Prompt: "sush> "`, `HistoryFile: $XDG_STATE_HOME/sush/history` or `~/.local/state/sush/history`, directory created, `AutoComplete` adapter over `Complete`); `readline.ErrInterrupt` continues, `io.EOF` exits 0. Non-interactive reads lines from `s.In` with bufio.
  - `func Complete(line string) []string`: full-word candidates for the word being typed
  - `func passthroughShell(getenv func(string) string) string`: `$SHELL`, or `/bin/sh` when empty or basename is `sush`

Line: trim; empty or `#...` does nothing; a leading `sush` word is dropped; built-ins `cd [dir|-|~]` (no arg means HOME; `-` means previous dir), `export K=V ...`, `exit [n]`, `help`; first word in Families goes to `Dispatch(fields)`; anything else runs `passthroughShell -c <line>` in the current dir and env with stdio wired to `s.In/s.Out/s.Err`.

- [ ] **Step 1: `go get github.com/ergochat/readline@v0.1.3`, then `go doc github.com/ergochat/readline Config` and `go doc github.com/ergochat/readline AutoCompleter`** to confirm `Prompt`, `HistoryFile`, `AutoComplete` and `Do(line []rune, pos int) ([][]rune, int)`.
- [ ] **Step 2: Write failing tests**
  - `TestLineDispatchesFamily`: `firewall allow in port 80` gives Dispatch args `[firewall allow in port 80]`; `sush firewall list` gives `[firewall list]`.
  - `TestLineCdExportPassthrough`: `cd <tmp>` makes Getwd equal tmp (restore with t.Cleanup); `export FOO=bar` makes Getenv FOO equal bar; `echo $FOO > out.txt` passes through and `<tmp>/out.txt` contains `bar`.
  - `TestLineExit`: `exit 3` gives (true, 3).
  - `TestPassthroughShellAvoidsSelf`: SHELL `/usr/local/bin/sush` gives `/bin/sh`; `/bin/zsh` gives `/bin/zsh`; empty gives `/bin/sh`.
  - `TestComplete`: `fire` gives `[firewall]`; `firewall a` gives `[allow]`; `firewall d` gives `[default delete deny]`; `firewall allow in p` gives `[port proto]`; `firewall allow proto ` gives `[any tcp udp]`.
- [ ] **Step 3: Run `go test ./internal/shell/`**, expect FAIL.
- [ ] **Step 4: Implement; wire `cli.Main` no-args to `shell.Run` with Dispatch calling the firewall path.**
- [ ] **Step 5: Run `go test ./...`**, expect PASS. Manual: `printf 'firewall --dry-run status\nexit\n' | bin/sush` prints the status block.
- [ ] **Step 6: Commit `feat(shell): interactive sush prompt with passthrough` and push.**

---

### Task 14: Container integration tests

**Files:**
- Create: `test/integration/run.sh`, `test/integration/lib.sh`, `test/integration/images/{debian-nft,debian-ufw,debian-iptables,arch-nft,alma-firewalld}/Dockerfile`, `test/integration/scenarios/{debian-nft,debian-ufw,debian-iptables,arch-nft,alma-firewalld,ssh-guard}.sh`

**Interfaces:**
- Consumes: the built binary `bin/sush`

`run.sh` builds `CGO_ENABLED=0 go build -o bin/sush ./cmd/sush`, builds each image as `sush-it-<name>`, and runs each scenario with `timeout 300 docker run --rm --cap-add NET_ADMIN --cap-add NET_RAW -v "$PWD/bin/sush:/usr/local/bin/sush:ro" -v "$PWD/test/integration:/it:ro" sush-it-<img> /it/scenarios/<s>.sh`. Each scenario starts with `ln -s /usr/local/bin/sush /usr/local/bin/firewall`. Then it runs the functional check: `docker network create sush-it-net`, a debian-nft server container running `nc -lk 8080`, `firewall deny in port 8080` via `docker exec`, client `nc -z -w2 <server> 8080` must fail, then `firewall delete deny in port 8080` and it must succeed; clean up containers and network with a `trap`. Prints `all scenarios passed` and exits 0 only if every check passed. `lib.sh` gives `expect_contains <needle> <cmd...>`, `expect_not_contains`, `expect_exit <code> <cmd...>`.

Images: debian:trixie + `nftables netcat-openbsd` (+ `ufw` / `iptables iptables-persistent` preseeded noninteractive); archlinux + `nftables openbsd-netcat`; almalinux:9 + `firewalld dbus-daemon nmap-ncat`.

Scenario assertions:
- debian-nft: `firewall status` shows `backend: nft`; `firewall default deny in` gives `nft list ruleset` containing `policy drop`; `firewall allow in from 1.1.1.1 port 53` gives the ruleset containing `ip saddr 1.1.1.1` and `sush: allow in from 1.1.1.1 port 53`; a repeat prints `already present`; `grep -c 'include "/etc/sush/sush.nft"' /etc/nftables.conf` is 1 after three changes; `nft flush ruleset && nft -f /etc/nftables.conf` restores `table inet sush`; `iptables -A INPUT -s 198.51.100.9 -j DROP` then `firewall status` still shows `backend: nft` and a warning containing `iptables-nft`; `firewall delete allow in from 1.1.1.1 port 53` removes it.
- debian-ufw: `ufw --force enable && ufw allow 80` first; status shows `backend: ufw`; adding the 1.1.1.1 rule shows it in `ufw status`; `firewall deny in from 5.5.5.5 port 80` stderr contains `never matches`; delete removes it; `firewall --temp allow in port 9` exits 1 with `runtime-only`.
- debian-iptables: `iptables -A INPUT -p tcp --dport 22 -j ACCEPT; iptables -A INPUT -j REJECT`; `nft add table inet other; nft add chain inet other input '{ type filter hook input priority 0; policy drop; }'` makes `firewall allow in port 80` exit 1 with `2 rulesets`; `nft delete table inet other`; status shows `backend: iptables`; `firewall allow in port 80` gives `iptables -S INPUT` listing `-j SUSH-INPUT` before `-j REJECT`; `/etc/iptables/rules.v4` contains `SUSH-INPUT`; re-adding `inet other` makes `firewall allow in port 81` exit 0 with a warning containing `inet other` (sticky).
- arch-nft: `nft -f /etc/nftables.conf`; `firewall allow in port 80`; in `nft -a list chain inet filter input` the `jump sush_in` line comes before the line containing `reject`.
- alma-firewalld: start `dbus-daemon --system --fork` and `firewalld --nofork --nopid &`, wait up to 30s for `firewall-cmd --state`; status shows `backend: firewalld`; two adds give `--list-rich-rules` containing `priority="1000"` and `priority="1001"`, also present in `--permanent --list-rich-rules`; `firewall allow out to 9.9.9.9 port 53` gives `--get-policies` containing `sush-out`; delete removes from both lists.
- ssh-guard (debian-nft image): `export SSH_CONNECTION="203.0.113.7 50000 172.17.0.2 22"`; `firewall default deny in </dev/null` exits 1 with `--yes`; `firewall --yes default deny in` leaves the ruleset containing `ip saddr 203.0.113.7 tcp dport 22 accept` and `policy drop`.

- [ ] **Step 1: Write images, lib.sh, scenarios and run.sh.**
- [ ] **Step 2: Run `test/integration/run.sh`**; fix backend code (with a unit test reproducing each failure first) until it prints `all scenarios passed`.
- [ ] **Step 3: Commit `test: docker integration scenarios for all backends` and push.**

---

### Task 15: README and final verification

**Files:**
- Create: `README.md`

README sections: what sush is; install (`CGO_ENABLED=0 go build -o bin/sush ./cmd/sush`, copy to `/usr/local/bin`, `ln -s sush /usr/local/bin/firewall`); command reference (the grammar from the spec); the translation example for all four backends (`firewall allow input from 1.1.1.1 port 53`); backend selection order and the `backend = auto | ask | ufw | firewalld | nft | iptables` knob in `/etc/sush/config` plus `--backend`; ordering (first added wins, existing rules first); SSH guard; persistence per backend and distro; limits (v1 non-goals); development (`go test ./...`, `test/integration/run.sh`).

- [ ] **Step 1: Write README.md** (no em dashes).
- [ ] **Step 2: Verify:** `go vet ./... && go test ./...` passes; `CGO_ENABLED=0 go build -o bin/sush ./cmd/sush && file bin/sush` reports `statically linked`; `bin/sush firewall --dry-run allow in from 1.1.1.1 port 53` on the host prints `> ` lines and `dry run: nothing changed`, or a clear root-access warning; `test/integration/run.sh` prints `all scenarios passed`; `grep -rnP '\x{2014}' --include='*.go' --include='*.md' --include='*.sh' .` finds nothing.
- [ ] **Step 3: Commit `docs: README` and push.**
