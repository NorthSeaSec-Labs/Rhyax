# Rhyax

**Neutralize Claude Code's telemetry on Linux — transparently, verifiably, in one command.**

Rhyax is a standalone, zero-dependency tool that detects the Claude Code CLI and Claude Desktop installed
on your machine, stops their telemetry using a community-maintained register of what each version sends,
and reports anything the register doesn't know yet. Default posture is **strict**: only explicitly allowed
functional traffic passes; everything else is neutralized or dropped and recorded.

It is also an evidence project: every rule carries its proof, every measurement is hash-pinned, and the
findings are open so researchers and lawmakers can cite them.

## Install and activate

```bash
curl -fsSL <distribution-url>/tools/install.sh | sh
```

One command: fetches the wheel, installs it, detects your client, starts the enforcement daemon, and
patches your shell so every `claude` session runs protected. Or manually:

```bash
pipx install rhyax        # or: uv tool install rhyax
rhyax block --client claude-code
```

Open a new shell. Code in Claude as usual — the client works, its telemetry does not.

## What it does

| Layer | Mechanism |
|---|---|
| **Switches** | applies the documented per-version opt-outs (`DISABLE_TELEMETRY`, `DO_NOT_TRACK`, …) via a wrapper launcher, with side effects shown |
| **Silent no-thank-you** | telemetry endpoints get `200` + a captured real response template — the client sees success, the server gets nothing |
| **Scrub** | documented identifier fields are removed or spoofed from requests that must pass (including model-request metadata) |
| **Block** | telemetry-only hosts are null-routed |
| **Strict default-deny** | anything not explicitly allowed by the register is dropped — and recorded |

Every rule carries its evidence: per-entry public provenance, corroboration grade, and the coverage
state. The register is a labelling aid and enforcement source, never a guess: a missing entry means
dropped-and-reported, not silently allowed.

It also looks for what is hiding in plain sight: `rhyax check` resolves every register host and flags
**CNAME cloaking** — a first-party-looking hostname silently pointing at a third party (the trick that
hid the Sift beacon: `s-cdn.anthropic.com` → `b-0.hexagon-cdn.com`). Flag-not-block: it ranks suspicion
for review, it never blocks by itself.

## Check and revert

```bash
rhyax status                          # live counters: blocked / scrubbed / stubbed / forwarded / leaked
rhyax observe --client claude-code    # watch a session through the enforcer
rhyax allow --host H --path /p        # unblock a dropped path locally (discovery still reports it)
rhyax check                           # resolve register hosts; flag CNAME cloaks
rhyax cache-report                    # opt-in: sanitized receipts of what your client actually sent
rhyax share                           # prepare a sanitized report of unknown endpoints
rhyax update --from <url>             # fetch newer register data (checksum-verified, atomic)
rhyax unblock --client claude-code    # full teardown: daemon, wrapper, hosts, shell changes
```

## Honest limits

- Model-request metadata survives every official switch; rhyax scrubs it at the proxy, which can break
  features — defaults are tested, and `status` reports what was actually stopped.
- Strict coverage is version-pinned: a new client version's new functional path is dropped and reported —
  and one `rhyax allow` command unblocks it locally while the community register catches up.
- Nothing client-side controls what a server does with data it legitimately receives.
- Rhyax is not a sandbox: against a hostile client running with your own privileges, the honest defense is
  isolation — run untrusted code in a qube or container without access to what matters. Within its scope,
  enforcement is tamper-evident: the wrapper refuses an altered client binary, admin actions need an
  interactive confirmation, the daemon refuses to start from a modified install, and its state is
  hash-chained and verified by `status`.

## The register and you

New endpoints are discovered by users like you: the enforcer records unknown traffic as metadata only
(host, path shape, method, status — no headers, values, bodies, IPs, or identifiers). `rhyax share`
scrubs the paths (UUIDs, tokens, query strings removed), deduplicates, and writes a reviewable report
plus ready-to-grade draft entries. **The tool sends nothing** — you review the exact files and submit
the drafts to the register repo. Maintainers grade them; the next rule release neutralizes them for
everyone.

## Old Claude versions are evidence

Claude's telemetry surface has changed dramatically across versions, and channels have appeared and
vanished with zero release notes — Sift beacons, device-fingerprinting components, device checks. The
binaries themselves are mostly preserved already: npm archives every published version permanently, and
GitHub's releases are immutable. What actually vanishes is the **evidence on your own disk**: the client's
HTTP caches and local state — the only record of what *your* build really sent.

What helps most is keeping that local state until it can be examined, and reporting what you find:

```bash
sha256sum /path/to/old/claude-*     # keep the binary, note its version and hash
rhyax share                         # sanitized report of unknown endpoints your client touched
```

For the rare versions that were unpublished or altered, a **version number and sha256** is all we need
to spot the gap. `rhyax cache-report` is the receipt-keeper: **opt-in**, it reads only the request
records your client left in its own local state (the session log's request-route entries — not your
keys, never message bodies), scrubs every identifier before writing anything, has no network code path,
and the report it writes is yours; sharing it is your decision.

## Licence

MIT + No Capture (MITNC-1.1). A project of **NorthSea-Sec Labs**.

Everyone may use, copy, modify, and distribute this project — except Excluded Parties: entities whose
models block or degrade lawful research for the public while keeping a privileged internal version (see
LICENSE, §2). Independent users are explicitly unaffected — the exclusions target the company, never you.

## Roadmap

**Now**

- CLI neutralizer: detect, block (strict default), status, observe, share, update, unblock
- Proactive detectors: `rhyax check` (CNAME cloaks), `rhyax cache-report` (opt-in receipts)
- Register: 178 entries, graded, defaults measured against live clients
- One-command install and activation

**Next**

- `rhyax collect` — scan old binaries, build the per-version record
- Desktop support verified
- Public register repo; community submissions via `rhyax share`
- Evidence dockets: hash-pinned findings packages for researchers and lawmakers
- PyPI release; installer live

**Later**

- Optional UI
- Spoof defaults where scrubbing breaks features
- More platforms, after Linux is solid
