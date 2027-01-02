"""Rhyax CLI — detect and status."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import replace
from pathlib import Path
from typing import Any

from rhyax import __version__
from rhyax.apply import (
    apply_settings_switch,
    patch_shell_rc,
    remove_hosts_file,
    remove_launcher,
    restore_settings_switches,
    unpatch_shell_rc,
    write_hosts_file,
    write_launcher,
)
from rhyax.ca import generate_ca
from rhyax.cacheforensics import (
    extract_urls,
    iter_state_records,
    report as cache_url_report,
    state_report,
)
from rhyax.daemon import (
    DAEMON_DIR,
    SYSTEM_DIR,
    DEFAULT_PORT,
    current_port,
    daemon_paths,
    is_running,
    read_state,
    start_daemon,
    stop_daemon,
    system_paths,
)
from rhyax.detect import DetectedClient, discover, version_candidates
from rhyax.dnscheck import cloak_verdict, query_dns, resolve_chain
from rhyax.enforce import EnforcingProxy
from rhyax.integrity import (
    chain_append,
    record_install_manifest,
    verify_chain,
    verify_install_manifest,
)
from rhyax.localrules import add as local_allow_add
from rhyax.localrules import as_register_rules, load as local_rules_load
from rhyax.localrules import remove as local_allow_remove
from rhyax.nftblock import blocklist_installed, remove_blocklist
from rhyax.render import render_cache_report, render_check, render_share, write_text
from rhyax.rules import RuleSet, resolve_paths
from rhyax.share import build_report, collect_unknown, draft_entries
from rhyax.update import fetch_update


def _print_json(payload: Any) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False))


def _load_rules(args: argparse.Namespace) -> RuleSet:
    from rhyax.rules import load_rules

    rules_path, manifest_path, _source = resolve_paths(args.rules, args.data_dir)
    rules = load_rules(rules_path, manifest_path)
    local = as_register_rules()
    if local:
        rules = replace(rules, allow_rules=rules.allow_rules + tuple(local))
    return rules


def _require_confirmation(action: str, token: str) -> int:
    """Admin actions need a human at a terminal typing an explicit token.

    Returns 0 when confirmed, nonzero to refuse. Non-TTY invocations are always
    refused — a scripted caller cannot silently change enforcement.
    """
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        print(
            f"rhyax: admin action refused: '{action}' requires an interactive "
            "terminal. Run it yourself in a shell.",
            file=sys.stderr,
        )
        return 3
    print(f"rhyax admin action: {action}")
    answer = input(f"Type '{token}' to confirm: ")
    if answer.strip() != token:
        print("rhyax: not confirmed; nothing changed.", file=sys.stderr)
        return 3
    return 0

def _version_status(rules: RuleSet, client_name: str, version: str | None) -> dict[str, Any]:
    known = rules.register_versions.get(client_name, [])
    if version is None:
        return {"status": "no_version", "newer_than_register": False, "register_versions": known}
    if not known:
        return {"status": "no_entry", "newer_than_register": False, "register_versions": known}
    parts = version.split(".")
    newest = max(
        (tuple(int(p) for p in v.split(".")) for v in known),
        default=None,
    )
    try:
        newer = tuple(int(p) for p in parts) > newest  # type: ignore[arg-type]
    except ValueError:
        newer = False
    matched = version in known
    return {
        "status": "matched" if matched else "no_entry",
        "newer_than_register": newer,
        "register_versions": known,
    }


def _resolve_version(
    rules: RuleSet,
    client_name: str,
    version: str | None,
    candidates: list[str],
) -> tuple[str | None, bool]:
    """Resolve the detected version against the register; second item = was-resolved."""
    if version is None:
        return None, False
    known = set(rules.register_versions.get(client_name, []))
    if version in known:
        return version, False
    for candidate in candidates:
        if candidate in known:
            return candidate, True
    return version, False


def _plan_for_client(rules: RuleSet, client_name: str, version: str | None) -> dict[str, Any]:
    applies = version is not None
    path_rules = [
        rule for rule in rules.path_rules
        if rule.get("client") == client_name and (not applies or version in rule.get("versions", []))
    ]
    switches = [
        rule for rule in rules.switches
        if rule.get("client") == client_name and (not applies or version in rule.get("versions", []))
    ]
    return {
        "hosts_to_block": list(rules.hosts_blocklist),
        "stub_paths": [{"host": rule["host"], "path": rule["path"]} for rule in path_rules],
        "switches": [{"switch": rule["switch"], "detail": rule["detail"]} for rule in switches],
    }


def _cmd_detect(args: argparse.Namespace) -> int:
    """Detect installed Claude clients and print them as JSON."""
    detected = discover()
    _print_json(
        {
            "detected": [
                {
                    "client_name": d.client_name,
                    "version": d.version,
                    "binary_path": str(d.binary_path),
                    "sha256": d.sha256,
                }
                for d in detected
            ],
            "count": len(detected),
        }
    )
    return 0


def _cmd_status(args: argparse.Namespace) -> int:
    """Report the verified rules and the neutralization plan per detected client."""
    rules = _load_rules(args)
    clients: list[dict[str, Any]] = []
    for client in discover():
        candidates = version_candidates(client.binary_path)
        resolved, was_resolved = _resolve_version(
            rules, client.client_name, client.version, candidates
        )
        clients.append(
            {
                "client_name": client.client_name,
                "detected_version": client.version,
                "version": resolved,
                "version_resolved_from_register": was_resolved,
                "binary_path": str(client.binary_path),
                "sha256": client.sha256,
                "register": _version_status(rules, client.client_name, resolved),
                "plan": _plan_for_client(rules, client.client_name, resolved),
            }
        )
    _print_json(
        {
            "tool": f"rhyax {__version__}",
            "rules": {
                "data_version": rules.data_version,
                "sha256": rules.sha256,
                "schema_version": rules.schema_version,
                "verified": True,
            },
            "daemon": _daemon_status(),
            "local_allow_rules": local_rules_load()["allow"],
            "integrity": {
                "install_verified": verify_install_manifest(
                    Path(__file__).resolve().parent, daemon_paths()["manifest"]
                )[0],
                "state_chain": verify_chain(daemon_paths()["chain"]),
            },
            "clients": clients,
        }
    )
    return 0


def _cmd_check(args: argparse.Namespace) -> int:
    """Resolve watched hosts and report CNAME-cloak verdicts."""
    rules = _load_rules(args)
    cloaked: list[dict[str, Any]] = []
    neutral: list[dict[str, Any]] = []
    unresolved: list[dict[str, Any]] = []
    ok = 0
    for host in rules.hosts_watch:
        chain = resolve_chain(host)
        if query_dns(host) is None:
            verdict = "unresolved"
        else:
            verdict = cloak_verdict(host, chain)
        entry = {"host": host, "chain": chain, "verdict": verdict}
        if verdict == "cloaked":
            cloaked.append(entry)
        elif verdict == "neutral-cdn":
            neutral.append(entry)
        elif verdict == "unresolved":
            unresolved.append(entry)
        else:
            ok += 1
    report = {
        "tool": f"rhyax {__version__}",
        "checked": len(rules.hosts_watch),
        "cloaked": cloaked,
        "neutral": neutral,
        "unresolved": unresolved,
        "ok": ok,
    }
    report_txt = write_text(
        Path.home() / ".config" / "rhyax" / "check-report.txt",
        render_check(report),
    )
    report["report_txt"] = str(report_txt)
    _print_json(report)
    return 0


def _find_client(client_name: str) -> DetectedClient | None:
    matches = [
        client
        for client in discover()
        if client.client_name == client_name and client.version is not None
    ]
    return matches[0] if matches else None


def _cmd_block(args: argparse.Namespace) -> int:
    """Apply switches via wrapper launcher and write the hosts blocklist (layers 1–2)."""
    rules = _load_rules(args)
    client = _find_client(args.client)
    if client is None:
        _print_json({"error": f"no installed {args.client} found", "hint": "run `rhyax detect`"})
        return 2

    version = client.version
    candidates = version_candidates(client.binary_path)
    version, was_resolved = _resolve_version(rules, client.client_name, version, candidates)
    register = _version_status(rules, client.client_name, version)
    switches = [
        entry
        for entry in rules.switches
        if entry.get("client") == client.client_name
        and version in entry.get("versions", [])
    ]

    launcher: Path | None = None
    if register["status"] == "matched" and client.client_name == "claude-code":
        record_install_manifest(Path(__file__).resolve().parent, daemon_paths()["manifest"])
        system_active = _system_daemon_active()
        if system_active:
            daemon_result: dict[str, Any] = {
                "started": True,
                "detail": "privileged daemon already active",
            }
            try:
                daemon_port = int(system_paths()["port"].read_text().strip())
            except (OSError, ValueError):
                daemon_port = args.port
            ca_cert = system_paths()["ca"] / "ca.pem"
        else:
            daemon_result = start_daemon(args.port)
            daemon_port = current_port() if is_running() else None
            ca_cert = daemon_paths()["ca"] / "ca.pem"
        launcher = write_launcher(
            args.launcher_dir,
            client.binary_path,
            switches,
            proxy=("127.0.0.1", daemon_port) if daemon_port else None,
            ca_cert=ca_cert if daemon_port and ca_cert.is_file() else None,
            expected_sha256=client.sha256,
        )
        if not daemon_result["started"]:
            print(
                f"rhyax: warning: enforcement daemon not running: {daemon_result.get('detail')}",
                file=sys.stderr,
            )
    settings_results: list[dict[str, Any]] = []
    settings_entries = [
        entry for entry in switches if entry.get("apply_mode") == "settings-file"
    ]
    for entry in settings_entries:
        settings_results.append(apply_settings_switch(entry))
    hosts_file = write_hosts_file(args.hosts_file, list(rules.hosts_blocklist))

    payload: dict[str, Any] = {
        "client": client.client_name,
        "version": version,
        "detected_version": client.version,
        "version_resolved_from_register": was_resolved,
        "register": register,
        "switches_applied": [entry["switch"] for entry in switches] if launcher else [],
        "switches_note": (
            "version not in register; no switches applied (hosts blocklist still written)"
            if register["status"] != "matched"
            else (
                "no documented application surface for this client's switches"
                if not switches
                else None
            )
        ),
        "launcher": str(launcher) if launcher else None,
        "hosts_file": str(hosts_file),
        "hosts_blocked": list(rules.hosts_blocklist),
        "settings_switches": settings_results,
        "daemon": _daemon_status(),
        "shell_rcs_patched": patch_shell_rc(args.rc_files, args.launcher_dir),
        "path_prepend": f"export PATH={args.launcher_dir}:$PATH" if launcher else None,
        "revert": f"rhyax unblock --client {client.client_name}",
    }
    _print_json(payload)
    return 0


def _cmd_unblock(args: argparse.Namespace) -> int:
    """Remove everything ``block`` created (wrapper launcher and hosts file)."""
    if _system_daemon_active() and os.geteuid() != 0:
        print(
            "rhyax: the privileged daemon is active — removal needs root: "
            "run `sudo rhyax unblock ...`",
            file=sys.stderr,
        )
        return 4
    gate = _require_confirmation("unblock: remove all enforcement", "unblock")
    if gate:
        return gate
    rules = _load_rules(args)
    daemon_stopped = stop_daemon()
    rcs_unpatched = unpatch_shell_rc(args.rc_files)
    removed_launcher = remove_launcher(args.launcher_dir)
    removed_hosts = remove_hosts_file(args.hosts_file)
    settings_entries = [
        entry for entry in rules.switches if entry.get("apply_mode") == "settings-file"
    ]
    settings_restored = restore_settings_switches(settings_entries)
    _print_json(
        {
            "launcher_removed": removed_launcher,
            "hosts_file_removed": removed_hosts,
            "settings_restored": settings_restored,
            "daemon_stopped": daemon_stopped,
            "shell_rcs_restored": rcs_unpatched,
        }
    )
    return 0


def _daemon_status() -> dict[str, Any]:
    """The resident daemon's state for block/status output."""
    paths = daemon_paths()
    running = is_running(paths)
    port = current_port(paths)
    state = read_state(paths)
    return {
        "running": running,
        "port": port,
        "counters": state.get("counters") if state else None,
        "started_at": state.get("started_at") if state else None,
        "strict": True,
    }


def _cmd_daemon(args: argparse.Namespace) -> int:
    """Resident enforcement daemon: fixed-port strict proxy with live state."""
    from rhyax.ca import PerRunCa

    paths = system_paths() if args.system else daemon_paths()
    state_dir = SYSTEM_DIR if args.system else DAEMON_DIR
    state_dir.mkdir(parents=True, exist_ok=True)
    if args.system and args.data_dir is None:
        args.data_dir = Path("/etc/rhyax/data")
    ca_dir = paths["ca"]
    ca_dir.mkdir(parents=True, exist_ok=True)
    ok, changed = verify_install_manifest(
        Path(__file__).resolve().parent, paths["manifest"]
    )
    if not ok:
        print(
            f"rhyax: error: install integrity failed: {', '.join(changed)} — "
            "refusing to enforce with a modified install",
            file=sys.stderr,
        )
        return 1
    ca_cert, ca_key = ca_dir / "ca.pem", ca_dir / "ca.key"
    if ca_cert.is_file() and ca_key.is_file():
        ca = PerRunCa(directory=ca_dir, ca_cert=ca_cert, ca_key=ca_key)
    else:
        ca = generate_ca(ca_dir)

    rules = _load_rules(args)
    nft_result: dict[str, Any] | None = None
    if args.system:
        from rhyax.localrules import as_register_rules as system_local_rules
        from rhyax.nftblock import install_blocklist

        local = system_local_rules()
        if local:
            rules = replace(rules, allow_rules=rules.allow_rules + tuple(local))
        try:
            nft_result = install_blocklist(list(rules.hosts_blocklist))
        except Exception as error:
            print(f"rhyax: error: nft install failed: {error}", file=sys.stderr)
            return 1
    upstream: tuple[str, int] | None = None
    if args.upstream_proxy is not None:
        host, _, port_text = args.upstream_proxy.partition(":")
        upstream = (host, int(port_text))
    proxy = EnforcingProxy(ca, state_dir, rules, strict=True, upstream_proxy=upstream)
    try:
        port = proxy.start(args.port)
    except OSError as error:
        print(f"rhyax: error: cannot bind 127.0.0.1:{args.port}: {error}", file=sys.stderr)
        return 1

    paths["pid"].write_text(str(os.getpid()) + "\n")
    paths["port"].write_text(str(port) + "\n")
    started_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    written_flows = 0

    def write_state() -> None:
        nonlocal written_flows
        flows = proxy.flows()
        with paths["flows"].open("a") as handle:
            for flow in flows[written_flows:]:
                handle.write(
                    json.dumps(
                        {
                            "method": flow.method,
                            "host": flow.host,
                            "port": flow.port,
                            "path": flow.path,
                            "status": flow.status,
                            "action": flow.action,
                            "detail": flow.detail,
                            "unclassified": flow.unclassified,
                        },
                        sort_keys=True,
                    )
                    + "\n"
                )
            written_flows = len(flows)
        paths["state"].write_text(
            json.dumps(
                {
                    "running": True,
                    "port": port,
                    "strict": True,
                    "started_at": started_at,
                    "counters": proxy.counters(),
                },
                indent=2,
                sort_keys=True,
            )
            + "\n"
        )
        chain_append(paths["chain"], "state", proxy.counters())

    def _dump_and_exit(_signum: int, _frame: object) -> None:
        write_state()
        proxy.stop()
        if args.system:
            try:
                remove_blocklist()
            except Exception:
                pass
        for name in ("pid", "port", "state"):
            try:
                paths[name].unlink()
            except OSError:
                pass
        sys.exit(0)

    signal.signal(signal.SIGTERM, _dump_and_exit)
    signal.signal(signal.SIGINT, _dump_and_exit)
    _print_json(
        {
            "daemon": "started",
            "system": bool(args.system),
            "port": port,
            "strict": True,
            "ca_cert": str(ca.ca_cert),
            **({"nft": nft_result} if nft_result else {}),
        }
    )
    sys.stdout.flush()
    while True:
        time.sleep(2)
        write_state()


def _cmd_observe(args: argparse.Namespace) -> int:
    """Run the installed client through the enforcing proxy and report the measurement."""
    rules = _load_rules(args)
    client = _find_client(args.client)
    if args.bin is not None:
        bin_path = args.bin
    elif client is not None:
        bin_path = client.binary_path
    else:
        _print_json({"error": f"no installed {args.client} found", "hint": "pass --bin"})
        return 2
    if not Path(bin_path).is_file():
        _print_json({"error": "client binary not found", "hint": "pass --bin"})
        return 2

    workdir = Path(tempfile.mkdtemp(prefix="rhyax-observe-"))
    ca = generate_ca(workdir)
    proxy = EnforcingProxy(ca, workdir, rules, strict=args.strict)
    port = proxy.start()
    proxy_url = f"http://127.0.0.1:{port}"
    env = os.environ.copy()
    for key in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        env[key] = proxy_url
    env["NODE_EXTRA_CA_CERTS"] = str(ca.ca_cert)

    command = [str(bin_path), *args.passthrough]
    if args.client == "claude-desktop":
        if shutil.which("certutil") is None:
            proxy.stop()
            shutil.rmtree(workdir, ignore_errors=True)
            _print_json(
                {
                    "error": "capture-blocked",
                    "reason": "certutil (libnss3-tools) is required for Desktop observation",
                }
            )
            return 2
        userdata = workdir / "userdata"
        userdata.mkdir()
        for certutil_args in (
            ["certutil", "-N", "-d", f"sql:{userdata}", "--empty-password"],
            ["certutil", "-A", "-d", f"sql:{userdata}", "-n", "rhyax-ca",
             "-t", "C,,", "-i", str(ca.ca_cert)],
        ):
            subprocess.run(certutil_args, capture_output=True, text=True, check=True)
        command = [
            str(bin_path),
            "--no-sandbox", "--disable-gpu",
            "--user-data-dir", str(userdata),
            "--proxy-server", proxy_url,
            *args.passthrough,
        ]

    started = time.monotonic()
    proc = subprocess.Popen(command, env=env)
    deadline = started + args.timeout
    while proc.poll() is None and time.monotonic() < deadline:
        time.sleep(0.5)
    client_exit: int | str
    if proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        client_exit = "timeout"
    else:
        assert proc.returncode is not None
        client_exit = proc.returncode
    proxy.stop()
    flows = proxy.flows()
    counters = proxy.counters()
    payload: dict[str, Any] = {
        "client": args.client,
        "version": client.version if client is not None else None,
        "register_status": (
            _version_status(rules, args.client, client.version)["status"]
            if client is not None and client.version is not None
            else "no_version"
        ),
        "duration_seconds": int(time.monotonic() - started),
        "client_exit": client_exit,
        "strict": args.strict,
        "counters": counters,
        "flows": [
            {
                "method": flow.method,
                "host": flow.host,
                "port": flow.port,
                "path": flow.path,
                "status": flow.status,
                "action": flow.action,
                "detail": flow.detail,
                "unclassified": flow.unclassified,
            }
            for flow in flows
        ],
        "out_dir": str(args.out_dir) if args.out_dir is not None else None,
    }
    if args.out_dir is not None:
        args.out_dir.mkdir(parents=True, exist_ok=True)
        with (args.out_dir / "flows.json").open("w") as handle:
            json.dump(payload["flows"], handle)
        with (args.out_dir / "summary.json").open("w") as handle:
            json.dump(payload, handle)
    shutil.rmtree(workdir, ignore_errors=True)
    _print_json(payload)
    return 0


def _cmd_update(args: argparse.Namespace) -> int:
    """Fetch, verify, and install the remote rule artifact (update protocol)."""
    try:
        result = fetch_update(
            args.from_url,
            args.data_dir if args.data_dir is not None else Path.home() / ".config" / "rhyax" / "data",
            dry_run=args.dry_run,
        )
    except (ValueError, OSError) as error:
        _print_json({"error": str(error), "local_artifact": "unchanged"})
        return 1
    _print_json(
        {
            "fetched": result.fetched,
            "verified": result.verified,
            "swapped": result.swapped,
            "already_current": result.already_current,
            "from_version": result.from_version,
            "to_version": result.to_version,
            "sha256": result.sha256,
            "detail": result.detail,
        }
    )
    return 0


def _cmd_share(args: argparse.Namespace) -> int:
    """Prepare a transparent, identifying-free report of unknown endpoints."""
    rules = _load_rules(args)
    flows = collect_unknown(args.flows)
    report = build_report(flows, rules.data_version, __version__)
    drafts = draft_entries(report, args.client)
    out_dir = args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    report_path = out_dir / f"share-{report['report_id']}.json"
    drafts_path = out_dir / f"drafts-{report['report_id']}.json"
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    drafts_path.write_text(json.dumps(drafts, indent=2, sort_keys=True) + "\n")
    report_txt = write_text(
        out_dir / f"share-{report['report_id']}.txt",
        render_share(report),
    )
    _print_json(
        {
            "report": str(report_path),
            "report_txt": str(report_txt),
            "draft_entries": str(drafts_path),
            "unknown_flows": len(flows),
            "contains": report["contains"],
            "next": (
                "Review the report, then submit the drafts to the register repo "
                "(PR or issue). The tool sends nothing by itself."
            ),
        }
    )
    return 0


def _cmd_cache_report(args: argparse.Namespace) -> int:
    """Opt-in: collect sanitized local evidence of what the client sent."""
    print(
        "rhyax cache-report: opt-in evidence collection. Reads ONLY request records and URLs "
        "your client left locally; never keys, message bodies, or POST payloads. Identifiers "
        "are scrubbed. Nothing is sent — the report is written for you, sharing is your decision.",
        file=sys.stderr,
    )
    http_cache: dict[str, Any] | None = None
    cache_dir = getattr(args, "cache_dir", None)
    if cache_dir is not None:
        cache_path = Path(cache_dir).expanduser()
        if cache_path.is_dir():
            rules = _load_rules(
                argparse.Namespace(
                    rules=getattr(args, "rules", None),
                    data_dir=getattr(args, "data_dir", None),
                )
            )
            urls, _skipped = extract_urls(str(cache_path))
            http_cache = cache_url_report(urls, rules.hosts_watch)
    state_dir = Path(getattr(args, "state_dir", Path.home() / ".claude")).expanduser()
    records = iter_state_records(str(state_dir))
    state = state_report(records) if records else {"records": 0}
    report_payload: dict[str, Any] = {"state": state, "http_cache": http_cache}
    report_path = Path.home() / ".config" / "rhyax" / "cache-report.json"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report_payload, indent=2, sort_keys=True) + "\n")
    summary = {
        "state": state,
        "http_cache": http_cache,
        "report_file": str(report_path),
    }
    report_txt = write_text(
        report_path.parent / "cache-report.txt",
        render_cache_report(summary),
    )
    summary["report_txt"] = str(report_txt)
    print(json.dumps(summary, sort_keys=True, ensure_ascii=False, separators=(",", ":")))
    return 0


def _cmd_allow(args: argparse.Namespace) -> int:
    """Add/remove/list local allow rules (strict failure-mode fix)."""
    if _system_daemon_active() and os.geteuid() != 0:
        print(
            "rhyax: the privileged daemon is active — admin changes need root: "
            "run `sudo rhyax allow ...`",
            file=sys.stderr,
        )
        return 4
    if args.list_rules:
        _print_json({"allow": local_rules_load()["allow"]})
        return 0
    action = (
        f"remove local allow rule {args.host} {args.path}"
        if args.remove_rule
        else f"allow path locally: {args.host} {args.path}"
    )
    gate = _require_confirmation(
        action,
        "remove" if args.remove_rule else f"{args.host} {args.path}",
    )
    if gate:
        return gate
    if args.remove_rule:
        removed = local_allow_remove(args.host, args.path)
        _print_json({"removed": removed, "host": args.host, "path": args.path})
    else:
        added = local_allow_add(args.host, args.path)
        _print_json({"added": added, "host": args.host, "path": args.path})
    # A running daemon enforces the old rules: restart it so the change takes effect.
    daemon_restarted = False
    if is_running():
        daemon_restarted = stop_daemon()
        if daemon_restarted:
            start_daemon(args.port)
    _print_json(
        {
            "daemon_restarted": daemon_restarted,
            "note": (
                "local overrides never silence discovery: dropped flows remain "
                "recorded and stay in `rhyax share`"
            ),
        }
    )
    return 0


def _system_daemon_active() -> bool:
    return blocklist_installed() or system_paths()["pid"].is_file()


def _cmd_install_daemon(args: argparse.Namespace) -> int:
    """Install and start the privileged systemd daemon (root only, tier 2)."""
    if os.geteuid() != 0:
        print("rhyax: install-daemon must run as root", file=sys.stderr)
        return 4
    unit = (
        "[Unit]\n"
        "Description=Rhyax enforcement daemon\n"
        "After=network.target\n\n"
        "[Service]\n"
        f"ExecStart=/usr/bin/env python3 -m rhyax.cli enforce-daemon --system --port {args.port} --strict\n"
        "Restart=always\n"
        "RestartSec=3\n"
        "NoNewPrivileges=true\n"
        "ProtectSystem=strict\n"
        "ProtectHome=true\n"
        "PrivateTmp=true\n"
        "ReadWritePaths=/etc/rhyax\n\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )
    unit_path = Path("/etc/systemd/system/rhyax-enforce.service")
    unit_path.write_text(unit)
    if args.wheel is not None:
        subprocess.run(
            [sys.executable, "-m", "pip", "install", "--upgrade", str(args.wheel)],
            check=True,
        )
    system_package = _find_system_package()
    if system_package is None:
        print(
            "rhyax: error: could not locate the system rhyax package — "
            "install it first (--wheel) or copy it into dist-packages",
            file=sys.stderr,
        )
        return 1
    record_install_manifest(system_package, system_paths()["manifest"])
    subprocess.run(["systemctl", "daemon-reload"], check=True)
    subprocess.run(["systemctl", "enable", "--now", "rhyax-enforce.service"], check=True)
    _print_json(
        {
            "installed": True,
            "unit": str(unit_path),
            "state_dir": str(SYSTEM_DIR),
            "port": args.port,
        }
    )
    return 0


def _find_system_package() -> Path | None:
    """The rhyax package directory under system site-packages, if present."""
    for pattern in (
        "/usr/lib/python3*/dist-packages/rhyax",
        "/usr/local/lib/python3*/dist-packages/rhyax",
        "/usr/lib/python3/dist-packages/rhyax",
    ):
        for candidate in sorted(Path("/").glob(pattern.lstrip("/"))):
            if (candidate / "__init__.py").is_file():
                return candidate
    return None


def _cmd_serve(args: argparse.Namespace) -> int:
    """Run the enforcing proxy as a daemon (integration seam): prints the port and CA,
    dumps counters + flows on SIGTERM/SIGINT."""
    rules = _load_rules(args)
    workdir = Path(tempfile.mkdtemp(prefix="rhyax-serve-"))
    ca_dir = args.ca_dir if args.ca_dir is not None else workdir / "ca"
    ca_dir.mkdir(parents=True, exist_ok=True)
    ca = generate_ca(ca_dir)
    upstream: tuple[str, int] | None = None
    if args.upstream_proxy is not None:
        host, _, port_text = args.upstream_proxy.partition(":")
        upstream = (host, int(port_text))
    proxy = EnforcingProxy(
        ca,
        workdir,
        rules,
        strict=args.strict,
        upstream_proxy=upstream,
    )
    port = proxy.start()
    _print_json({"port": port, "ca_cert": str(ca.ca_cert), "pid": os.getpid()})
    sys.stdout.flush()

    def _dump_and_exit(_signum: int, _frame: object) -> None:
        payload: dict[str, Any] = {
            "counters": proxy.counters(),
            "flows": [
                {
                    "method": flow.method,
                    "host": flow.host,
                    "port": flow.port,
                    "path": flow.path,
                    "status": flow.status,
                    "action": flow.action,
                    "detail": flow.detail,
                    "unclassified": flow.unclassified,
                }
                for flow in proxy.flows()
            ],
        }
        if args.out_dir is not None:
            args.out_dir.mkdir(parents=True, exist_ok=True)
            with (args.out_dir / "summary.json").open("w") as handle:
                json.dump(payload, handle)
            with (args.out_dir / "flows.json").open("w") as handle:
                json.dump(payload["flows"], handle)
        proxy.stop()
        sys.exit(0)

    signal.signal(signal.SIGTERM, _dump_and_exit)
    signal.signal(signal.SIGINT, _dump_and_exit)
    while True:
        time.sleep(1)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rhyax",
        description="Detect and neutralize Claude client telemetry",
    )
    parser.add_argument(
        "--rules",
        type=Path,
        help="directory holding rules.json + manifest.json (default: bundled)",
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        help="user data directory for updated rules (default: ~/.config/rhyax/data)",
    )
    subparsers = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")
    detect = subparsers.add_parser("detect", help="detect installed Claude clients (no execution)")
    detect.set_defaults(func=_cmd_detect)
    status = subparsers.add_parser("status", help="verified rules and neutralization plan")
    status.set_defaults(func=_cmd_status)

    check = subparsers.add_parser(
        "check", help="resolve register hosts and report CNAME-cloak verdicts"
    )
    check.set_defaults(func=_cmd_check)

    block = subparsers.add_parser(
        "block", help="apply switches via wrapper launcher and write the hosts blocklist"
    )
    block.add_argument("--client", required=True, help="client name (claude-code or claude-desktop)")
    block.add_argument(
        "--launcher-dir",
        type=Path,
        default=Path.home() / ".config" / "rhyax" / "bin",
        help="directory for the wrapper launcher (default: %(default)s)",
    )
    block.add_argument(
        "--hosts-file",
        type=Path,
        default=Path.home() / ".config" / "rhyax" / "hosts.block",
        help="user-owned hosts blocklist file (default: %(default)s)",
    )
    block.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PORT,
        help="enforcement daemon port (default: %(default)s)",
    )
    block.add_argument(
        "--rc-files",
        type=Path,
        nargs="+",
        default=[
            Path.home() / ".bashrc",
            Path.home() / ".zshrc",
            Path.home() / ".profile",
        ],
        help="shell rc files to prepend the launcher dir to (default: bashrc, zshrc, profile)",
    )
    block.set_defaults(func=_cmd_block)

    unblock = subparsers.add_parser("unblock", help="remove everything block created")
    unblock.add_argument("--client", required=True, help="client name (claude-code or claude-desktop)")
    unblock.add_argument(
        "--launcher-dir",
        type=Path,
        default=Path.home() / ".config" / "rhyax" / "bin",
        help="directory of the wrapper launcher (default: %(default)s)",
    )
    unblock.add_argument(
        "--hosts-file",
        type=Path,
        default=Path.home() / ".config" / "rhyax" / "hosts.block",
        help="user-owned hosts blocklist file (default: %(default)s)",
    )
    unblock.add_argument(
        "--rc-files",
        type=Path,
        nargs="+",
        default=[
            Path.home() / ".bashrc",
            Path.home() / ".zshrc",
            Path.home() / ".profile",
        ],
        help="shell rc files to restore (default: bashrc, zshrc, profile)",
    )
    unblock.set_defaults(func=_cmd_unblock)

    daemon = subparsers.add_parser(
        "enforce-daemon", help="resident enforcement daemon (started by block)"
    )
    daemon.add_argument("--port", type=int, default=DEFAULT_PORT)
    daemon.add_argument("--strict", action="store_true")
    daemon.add_argument("--upstream-proxy", help="host:port of an upstream recording proxy")
    daemon.add_argument("--system", action="store_true", help="privileged mode: /etc/rhyax + nft blocklist")
    daemon.set_defaults(func=_cmd_daemon)

    install_daemon = subparsers.add_parser(
        "install-daemon",
        help="install the privileged systemd daemon (root, tier 2)",
    )
    install_daemon.add_argument("--port", type=int, default=DEFAULT_PORT)
    install_daemon.add_argument("--wheel", type=Path, help="wheel to install system-wide")
    install_daemon.set_defaults(func=_cmd_install_daemon)

    observe = subparsers.add_parser(
        "observe", help="run the client through the enforcing proxy and report the measurement"
    )
    observe.add_argument("--client", required=True, help="client name (claude-code or claude-desktop)")
    observe.add_argument("--timeout", type=int, default=30, help="observation window in seconds (default: %(default)s)")
    observe.add_argument("--bin", type=Path, help="client binary override")
    observe.add_argument("--strict", action="store_true", help="drop unknown traffic instead of allowing it")
    observe.add_argument("--out-dir", type=Path, help="write flows.json and summary.json here")
    observe.add_argument("passthrough", nargs=argparse.REMAINDER, help="extra arguments passed to the client")
    observe.set_defaults(func=_cmd_observe)

    update = subparsers.add_parser(
        "update", help="fetch, verify, and install updated rules (update protocol)"
    )
    update.add_argument("--from", dest="from_url", required=True, help="distribution base URL")
    update.add_argument("--dry-run", action="store_true", help="fetch and verify without installing")
    update.set_defaults(func=_cmd_update)

    share = subparsers.add_parser(
        "share",
        help="prepare a sanitized report of unknown endpoints for the register",
    )
    share.add_argument(
        "--flows",
        type=Path,
        default=Path.home() / ".config" / "rhyax" / "daemon" / "flows.jsonl",
        help="flow record file (default: the daemon's)",
    )
    share.add_argument("--client", default="claude-code", help="client for the draft entries")
    share.add_argument(
        "--out-dir",
        type=Path,
        default=Path.home() / ".config" / "rhyax" / "share",
        help="where the report and drafts are written (default: %(default)s)",
    )
    share.set_defaults(func=_cmd_share)

    cache_report = subparsers.add_parser(
        "cache-report",
        help="opt-in: collect sanitized local evidence of what your client sent",
    )
    cache_report.add_argument(
        "--state-dir",
        type=Path,
        default=Path.home() / ".claude",
        help="client state directory (default: %(default)s)",
    )
    cache_report.add_argument(
        "--cache-dir",
        type=Path,
        default=None,
        help="Chromium blockfile HTTP cache directory to inspect (optional)",
    )
    cache_report.set_defaults(func=_cmd_cache_report)

    allow = subparsers.add_parser(
        "allow",
        help="allow a dropped path locally (strict failure-mode fix)",
    )
    allow.add_argument("--host", help="host the path belongs to")
    allow.add_argument("--path", help="path or path fragment to allow")
    allow.add_argument("--remove", dest="remove_rule", action="store_true", help="remove the rule instead")
    allow.add_argument("--list", dest="list_rules", action="store_true", help="list local rules")
    allow.add_argument("--port", type=int, default=DEFAULT_PORT, help="daemon port for restart (default: %(default)s)")
    allow.set_defaults(func=_cmd_allow)

    serve = subparsers.add_parser(
        "serve", help="run the enforcing proxy as a daemon (integration seam)"
    )
    serve.add_argument("--upstream-proxy", help="host:port of the upstream recording proxy")
    serve.add_argument("--strict", action="store_true", help="drop unknown traffic")
    serve.add_argument("--ca-dir", type=Path, help="directory for the run CA (default: temp)")
    serve.add_argument("--out-dir", type=Path, help="write counters/flows here on shutdown")
    serve.set_defaults(func=_cmd_serve)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (ValueError, FileNotFoundError, KeyError) as error:
        print(f"rhyax: error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
