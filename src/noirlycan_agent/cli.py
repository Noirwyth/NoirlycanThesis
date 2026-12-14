"""``noirlycan-agent``: the lab agent (monitoring module) for a Windows 10/11 VM."""

from __future__ import annotations

import argparse
import dataclasses
import json
import sys
from pathlib import Path

from noirlycan_core.runtime.agent_config import apply_agent_config, load_agent_config


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if getattr(args, "config", None) is not None:
        apply_agent_config(args, load_agent_config(args.config))
    handlers = {
        "run": command_run,
        "spawn": command_spawn,
        "triage": command_triage,
        "batch": command_batch,
        "compare": command_compare,
        "replay": command_replay,
        "sandbox": command_sandbox,
    }
    handler = handlers.get(args.command)
    if handler is None:
        parser.print_help()
        return 2
    return handler(args)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="noirlycan-agent", description=__doc__)
    subparsers = parser.add_subparsers(dest="command")

    run = subparsers.add_parser("run", help="Watch the VM: Sysmon + Frida + file drops → detector")
    _add_collector_options(run)
    run.add_argument("--no-watch-files", action="store_true", help="Disable the dropped-executable folder watch")
    run.add_argument("--watch-path", action="append", default=[], help="Extra folder to watch (repeatable)")
    run.add_argument("--attach-pid", action="append", type=int, default=[], help="PID to attach Frida to")
    run.add_argument("--auto-attach-new-processes", action="store_true", help="Attach Frida to new processes")
    run.add_argument("--poll-interval", type=float, default=1.0, help="Loop interval in seconds")

    spawn = subparsers.add_parser("spawn", help="Spawn one sample under Frida and watch it")
    _add_collector_options(spawn)
    spawn.add_argument("argv", nargs=argparse.REMAINDER, help="Command line to spawn, after --")

    triage = subparsers.add_parser("triage", help="Static triage of one file")
    triage.add_argument("path")

    batch = subparsers.add_parser("batch", help="Run every EXE in a folder and report findings")
    _add_study_options(batch)
    batch.add_argument("--minimum-score", type=int, default=50)
    batch.add_argument("--watch-sysmon", action="store_true")
    batch.add_argument("--sysmon-only", action="store_true", help="Do not use Frida")

    compare = subparsers.add_parser("compare", help="Compare detection with Defender / VirusTotal")
    _add_study_options(compare)
    compare.add_argument("--defender", action="store_true")
    compare.add_argument("--virustotal", action="store_true", help="Query VirusTotal (needs VT_API_KEY)")
    compare.add_argument("--vt-delay", type=float, default=15.0)

    replay = subparsers.add_parser(
        "replay",
        help="Replay exported .evtx (sandbox guest logs) through the detection engines",
    )
    replay.add_argument("path", type=Path, help="EVTX file or directory of .evtx files")
    replay.add_argument("--minimum-score", type=int, default=50, help="Minimum finding score")
    replay.add_argument("--jsonl", type=Path, help="Session log path (default: logs/session-<timestamp>.jsonl)")
    replay.add_argument("--no-jsonl", action="store_true", help="Do not write a session log")

    sandbox = subparsers.add_parser(
        "sandbox",
        help="Detonate one file in a throwaway Windows Sandbox, then replay guest logs",
    )
    sandbox.add_argument("path", type=Path, help="Sample to analyse")
    sandbox.add_argument("--args", default="", help="Arguments passed to the sample")
    sandbox.add_argument("--dll-export", default="", help="rundll32 entry point for .dll samples")
    sandbox.add_argument("--timeout", type=int, default=90, help="Seconds the sample runs in-guest")
    sandbox.add_argument("--wait", type=int, default=None, help="Max seconds to wait for the guest (default timeout+240)")
    sandbox.add_argument("--memory-mb", type=int, default=0, help="RAM assigned to the sandbox VM")
    sandbox.add_argument("--network", action="store_true", help="Enable networking (default: isolated)")
    sandbox.add_argument("--sysmon", type=Path, default=None, help="Sysmon64.exe to stage (default: Sysmon/Sysmon64.exe)")
    sandbox.add_argument("--sysmon-config", type=Path, default=None, help="Sysmon config to stage (default: configs/sysmon-noirlycan.xml)")
    sandbox.add_argument("--no-sysmon", action="store_true", help="Do not stage Sysmon")
    sandbox.add_argument("--stage", type=Path, action="append", default=[], help="Extra file staged next to the sample (repeatable)")
    sandbox.add_argument("--tag", default="", help="Label appended to the run directory name")
    sandbox.add_argument("--runs-root", type=Path, default=None, help="Output root (default logs/sandbox_runs)")
    sandbox.add_argument("--minimum-score", type=int, default=50, help="Minimum finding score")
    sandbox.add_argument("--no-replay", action="store_true", help="Skip replaying exported .evtx")
    sandbox.add_argument("--generate-only", action="store_true", help="Stage + write run.wsb without launching")
    sandbox.add_argument("--local", action="store_true", help="Detonate on the host under Frida instead of Windows Sandbox")
    sandbox.add_argument("--pcap", action="store_true", help="--local: capture TCP traffic with pktmon -> capture.pcapng (needs elevation)")
    return parser


def _add_collector_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--watch-sysmon", action="store_true", help="Poll the Sysmon Operational log")
    parser.add_argument("--minimum-score", type=int, default=50, help="Minimum finding score")
    parser.add_argument("--jsonl", type=Path, help="Session log path (default: logs/session-<timestamp>.jsonl)")
    parser.add_argument("--no-jsonl", action="store_true", help="Do not write a session log")
    parser.add_argument("--raw-events", action="store_true", help="Also log raw Frida messages and Sysmon EID 10 (large)")
    parser.add_argument("--config", type=Path, help="Agent TOML exported from the dashboard")
    parser.add_argument(
        "--kill-on-beacon",
        action="store_true",
        help="Terminate the process when its outbound connection is flagged as a beacon",
    )
    parser.add_argument("--server", default="", help="Console host:port")
    parser.add_argument("--token", default="", help="Enrollment token from the dashboard")
    parser.add_argument("--agent-id", default="", help="Agent id registered on the dashboard")


def _add_study_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=120)
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--logs-dir", type=Path)


def command_run(args: argparse.Namespace) -> int:
    from noirlycan_agent.runtime.collector import run_collector

    return run_collector(args)


def command_spawn(args: argparse.Namespace) -> int:
    from noirlycan_agent.runtime.collector import run_spawn

    argv = args.argv[1:] if args.argv and args.argv[0] == "--" else args.argv
    if not argv:
        print("spawn requires a command line after --", file=sys.stderr)
        return 2
    return run_spawn(args, argv)


def command_triage(args: argparse.Namespace) -> int:
    from noirlycan_agent.runtime.triage import triage_file

    print(json.dumps(dataclasses.asdict(triage_file(args.path)), indent=2, sort_keys=True))
    return 0


def command_batch(args: argparse.Namespace) -> int:
    from noirlycan_agent.lab.batch_runner import run_batch, write_batch_report

    report = run_batch(
        args.input,
        timeout_seconds=args.timeout,
        watch_sysmon=args.watch_sysmon,
        minimum_score=args.minimum_score,
        logs_dir=args.logs_dir,
        use_frida=not args.sysmon_only,
        limit=args.limit,
    )
    write_batch_report(report, args.output)
    print(f"[+] Batch report written to {args.output}")
    return 0


def command_compare(args: argparse.Namespace) -> int:
    from noirlycan_agent.lab.batch_runner import write_batch_report
    from noirlycan_agent.lab.sandbox_compare import default_vt_api_key, run_compare_batch

    report = run_compare_batch(
        args.input,
        timeout_seconds=args.timeout,
        use_defender=args.defender,
        use_virustotal=args.virustotal,
        vt_api_key=default_vt_api_key(),
        logs_dir=args.logs_dir,
        limit=args.limit,
        vt_delay_seconds=args.vt_delay,
    )
    write_batch_report(report, args.output)
    print(f"[+] Comparison report written to {args.output}")
    return 0


def command_replay(args: argparse.Namespace) -> int:
    """Replay exported .evtx (sandbox guest logs) through the engines.

    Pipeline: Sysmon records -> parse_sysmon_xml -> SignatureEngine +
    Correlator (process/file context + EID-8 primitives).  Other channels
    (Security/PowerShell) become generic TelemetryEvents for signatures.
    """
    from noirlycan_agent.lab.evtx_replay import print_replay_summary, replay_evtx_dir

    if not args.path.exists():
        print(f"[!] Replay path not found: {args.path}", file=sys.stderr)
        return 2
    result = replay_evtx_dir(
        args.path,
        minimum_score=args.minimum_score,
        jsonl_path=args.jsonl,
        no_jsonl=args.no_jsonl,
    )
    print_replay_summary(result)
    return 0


def command_sandbox(args: argparse.Namespace) -> int:
    """Detonate one file inside a throwaway Windows Sandbox.

    Stages the sample + wsb_guest.ps1 (+ optional Sysmon) into a mapped
    folder, launches WindowsSandbox.exe with a generated .wsb, waits for
    the guest's done.flag, then replays the exported .evtx logs through
    the detection engines and writes report.json / summary.md.
    """
    from noirlycan_agent.lab.wsb_sandbox import run_local, run_sandbox

    if args.local:
        report = run_local(
            args.path,
            runs_root=args.runs_root,
            timeout_seconds=args.timeout,
            sample_args=args.args,
            dll_export=args.dll_export,
            tag=args.tag,
            minimum_score=args.minimum_score,
            pcap=args.pcap,
        )
        if report.get("error"):
            print(f"[!] {report['error']}", file=sys.stderr)
            return 1
        return 0

    report = run_sandbox(
        args.path,
        runs_root=args.runs_root,
        timeout_seconds=args.timeout,
        wait_seconds=args.wait,
        memory_mb=args.memory_mb,
        network=args.network,
        sysmon_exe=args.sysmon,
        sysmon_config=args.sysmon_config,
        no_sysmon=args.no_sysmon,
        sample_args=args.args,
        dll_export=args.dll_export,
        extra_files=args.stage,
        tag=args.tag,
        minimum_score=args.minimum_score,
        replay=not args.no_replay,
        launch=not args.generate_only,
    )
    if report.get("error"):
        print(f"[!] {report['error']}", file=sys.stderr)
        if report.get("wsb"):
            print(f"    .wsb staged at {report['wsb']} (--generate-only to only stage)")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
