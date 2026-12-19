#!/usr/bin/env python3
"""Entrypoint for the Professional Advanced Reverse Engineering Toolkit."""

from __future__ import annotations
import sys
from pathlib import Path
from typing import Callable, Dict, Any

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.prompt import Prompt, IntPrompt
from rich.progress import Progress

from config import APP_NAME, APP_VERSION, APP_FULL_NAME, ensure_output_dir
from core.file_analyzer import analyze_file
from core.string_extractor import extract_strings
from core.hex_viewer import hex_view, hex_to_ascii, compare_binaries
from android.apk_analyzer import analyze_apk
from binary.elf_analyzer import analyze_elf
from binary.pe_analyzer import analyze_pe
from binary.disassembler import disassemble_file
from security.secret_scanner import scan_file as scan_secrets_file
from security.security_analyzer import analyze_apk_security
from reports.report_generator import export_json, export_txt

console = Console()

BANNER = r"""
 ╦═╗╔═╗╦  ╦╔═╗╦═╗╔═╗╔═╗  ╔═╗╔╗╔╔═╗╦╔╗╔╔═╗╔═╗╦═╗╦╔╗╔╔═╗
╠╦╝║╣ ╚╗╔╝║╣ ╠╦╝╚═╗║╣   ║╣ ║║║║ ╦║║║║║╣ ║╣ ╠╦╝║║║║║ ╦
╩╚═╚═╝ ╚╝ ╚═╝╩╚═╚═╝╚═╝  ╚═╝╝╚╝╚═╝╩╝╚╝╚═╝╚═╝╩╚═╩╝╚╝╚═╝
╔╦╗╔═╗╔═╗╦  ╦╔═╦╔╦╗                                  
 ║ ║ ║║ ║║  ╠╩╗║ ║                                   
 ╩ ╚═╝╚═╝╩═╝╩ ╩╩ ╩                                   
"""


def banner() -> None:
    console.print(Panel.fit(
        f"[bold cyan]{BANNER}[/bold cyan]\n"
        f"[bold white]{APP_FULL_NAME}[/bold white]\n"
        f"[green]Version {APP_VERSION}[/green]",
        title="[bold yellow]REVERSE ENGINEERING TOOLKIT[/bold yellow]",
        border_style="cyan",
    ))


def _ask_path(prompt: str = "Enter target file path") -> Path:
    raw = Prompt.ask(f"[cyan]{prompt}[/cyan]").strip().strip('"').strip("'")
    if not raw:
        raise ValueError("Empty path")
    p = Path(raw).expanduser()
    if not p.exists() or not p.is_file():
        raise FileNotFoundError(f"Not a file: {p}")
    return p


def _run_progress(job: Callable[[], Any], label: str) -> Any:
    with Progress(transient=True) as prog:
        task = prog.add_task(f"[green]{label}...", total=None)
        try:
            return job()
        finally:
            prog.update(task, completed=True)


def menu_file_analysis() -> None:
    p = _ask_path()
    report = _run_progress(lambda: analyze_file(p), "Analyzing file")
    table = Table(title="File Analysis", show_header=False, border_style="cyan")
    table.add_column("Key", style="bold yellow")
    table.add_column("Value")
    for k, v in report.to_dict().items():
        if k == "hashes":
            for alg, h in v.items():
                table.add_row(f"hash[{alg}]", h)
        else:
            table.add_row(k, str(v))
    console.print(table)


def menu_strings() -> None:
    p = _ask_path()
    limit = IntPrompt.ask("Max strings to show [cyan](default 100)[/cyan]", default=100)
    out = _run_progress(lambda: extract_strings(p, limit=limit), "Extracting strings")
    console.print(Panel(f"[green]{len(out)} strings extracted[/green]"))
    for s in out[:limit]:
        console.print(f"[white]{s}[/white]")


def menu_hex_view() -> None:
    p = _ask_path()
    offset = IntPrompt.ask("Offset [cyan](default 0)[/cyan]", default=0)
    length = IntPrompt.ask("Length [cyan](default 256)[/cyan]", default=256)
    for line in hex_view(p, offset, length):
        console.print(f"[cyan]{line}[/cyan]")


def menu_hex_to_ascii() -> None:
    raw = Prompt.ask("[cyan]Hex string[/cyan]")
    console.print(Panel(hex_to_ascii(raw), title="ASCII Output"))


def menu_compare() -> None:
    a = _ask_path("First file")
    b = _ask_path("Second file")
    diffs = compare_binaries(a, b)
    if not diffs:
        console.print("[green]No differences found in common prefix[/green]")
    else:
        for off, ba, bb in diffs:
            console.print(f"[yellow]0x{off:08x}[/yellow]  "
                          f"[red]A={ba:02x}[/red]  [green]B={bb:02x}[/green]")


def menu_apk() -> None:
    p = _ask_path("APK file")
    report = _run_progress(lambda: analyze_apk(str(p)), "Analyzing APK")
    m = report.manifest
    console.print(Panel.fit(
        f"[bold]Package:[/bold] {m['package']}\n"
        f"[bold]Version:[/bold] {m['version_name']} ({m['version_code']})\n"
        f"[bold]SDK:[/bold] min={m['min_sdk']} target={m['target_sdk']}\n"
        f"[bold]Main Activity:[/bold] {m['main_activity']}\n"
        f"[bold]Debuggable:[/bold] {m['debuggable']}  "
        f"[bold]Backup:[/bold] {m['allow_backup']}  "
        f"[bold]Cleartext:[/bold] {m['uses_cleartext_traffic']}",
        title="Manifest Summary", border_style="green"))

    console.print(f"[cyan]Permissions:[/cyan] {len(m['permissions'])}")
    for perm in m['permissions']:
        console.print(f"  - {perm}")

    console.print(f"\n[cyan]DEX files:[/cyan] {len(report.dex_summary['dex_files'])}")
    for dex in report.dex_summary['dex_files']:
        console.print(f"  - {dex['name']}: {dex['count_classes']} classes, "
                      f"{dex['count_methods']} methods, {dex['count_strings']} strings")

    console.print(f"\n[cyan]Interesting files:[/cyan] {len(report.interesting_files)}")
    for f in report.interesting_files[:30]:
        console.print(f"  - {f}")

    if Prompt.ask("Export report? [cyan](json/txt/none)[/cyan]", default="json") == "json":
        out = export_json(report, "apk")
        console.print(f"[green]Saved:[/green] {out}")


def menu_elf() -> None:
    p = _ask_path("ELF binary")
    info = _run_progress(lambda: analyze_elf(p), "Analyzing ELF")
    table = Table(title="ELF Header", border_style="cyan")
    table.add_column("Field", style="bold yellow")
    table.add_column("Value")
    for k, v in info["header"].items():
        table.add_row(k, str(v))
    console.print(table)

    sec_table = Table(title="Sections", border_style="cyan")
    sec_table.add_column("Name")
    sec_table.add_column("Type")
    sec_table.add_column("Addr")
    sec_table.add_column("Size")
    for s in info["sections"][:40]:
        sec_table.add_row(s["name"], str(s["type"]), s["addr"], str(s["size"]))
    console.print(sec_table)


def menu_pe() -> None:
    p = _ask_path("PE binary")
    info = _run_progress(lambda: analyze_pe(p), "Analyzing PE")
    table = Table(title="PE Header", border_style="cyan")
    table.add_column("Field", style="bold yellow")
    table.add_column("Value")
    for k, v in info["header"].items():
        table.add_row(k, str(v))
    console.print(table)

    sec_table = Table(title="Sections", border_style="cyan")
    sec_table.add_column("Name")
    sec_table.add_column("VAddr")
    sec_table.add_column("VSize")
    sec_table.add_column("Entropy")
    for s in info["sections"]:
        sec_table.add_row(s["name"], s["vaddr"], str(s["vsize"]), str(s["entropy"]))
    console.print(sec_table)

    for imp in info["imports"][:20]:
        console.print(f"[yellow]{imp['dll']}[/yellow]: "
                      f"{', '.join(imp['symbols'][:10])}")


def menu_disasm() -> None:
    p = _ask_path("Binary/executable")
    machine = Prompt.ask("Architecture [cyan](x86_64/x86/arm/aarch64)[/cyan]",
                         default="x86_64")
    offset = IntPrompt.ask("Offset [cyan](default 0)[/cyan]", default=0)
    length = IntPrompt.ask("Length [cyan](default 1024)[/cyan]", default=1024)
    info = _run_progress(
        lambda: disassemble_file(p, machine, offset, length), "Disassembling")
    console.print(f"[green]{info['count']} instructions[/green]")
    for ins in info["instructions"][:80]:
        console.print(f"[cyan]{ins['addr']}[/cyan]  "
                      f"[white]{ins['mnemonic']:<8}[/white]  {ins['op_str']}")
    console.print(Panel(str(info["opcode_histogram"]), title="Top opcodes"))


def menu_secrets() -> None:
    p = _ask_path("File to scan for secrets")
    info = _run_progress(lambda: scan_secrets_file(p), "Scanning secrets")
    if not info["count"]:
        console.print("[green]No secrets found[/green]")
        return
    for hit in info["hits"]:
        console.print(f"[red]{hit['type']}[/red]: [white]{hit['match']}[/white] "
                      f"[dim]@ {hit['position']}[/dim]")


def menu_security() -> None:
    p = _ask_path("APK file")
    info = _run_progress(lambda: analyze_apk_security(str(p)), "Analyzing security")
    console.print(Panel.fit(
        f"[bold]Package:[/bold] {info['package']}\n"
        f"[bold]Score:[/bold] {info['score']}  "
        f"[bold]Rating:[/bold] {info['rating']}",
        title="Security Analysis", border_style="red"))

    table = Table(title="Findings", border_style="red")
    table.add_column("Severity", style="bold red")
    table.add_column("Rule")
    table.add_column("Detail")
    for f in info["findings"]:
        table.add_row(f["severity"], f["rule"], f["detail"])
    console.print(table)

    if Prompt.ask("Export report? [cyan](json/txt/none)[/cyan]", default="json") == "json":
        out = export_json(info, "security")
        console.print(f"[green]Saved:[/green] {out}")


MENU: Dict[str, tuple[str, Callable[[], None]]] = {
    "1":  ("File Analysis",       menu_file_analysis),
    "2":  ("String Extraction",   menu_strings),
    "3":  ("Hex Viewer",          menu_hex_view),
    "4":  ("Hex to ASCII",        menu_hex_to_ascii),
    "5":  ("Binary Comparison",   menu_compare),
    "6":  ("APK Analyzer",        menu_apk),
    "7":  ("ELF Analyzer",        menu_elf),
    "8":  ("PE Analyzer",         menu_pe),
    "9":  ("Disassembler",        menu_disasm),
    "10": ("Secret Scanner",      menu_secrets),
    "11": ("APK Security Check",  menu_security),
    "0":  ("Exit",                lambda: None),
}


def interactive_menu() -> None:
    while True:
        console.print()
        table = Table(title="[bold cyan]Main Menu[/bold cyan]",
                      border_style="cyan", show_header=False)
        table.add_column("Key", style="bold yellow", width=4)
        table.add_column("Action", style="white")
        for key, (label, _) in MENU.items():
            table.add_row(key, label)
        console.print(table)

        choice = Prompt.ask("[cyan]Select[/cyan]", default="0")
        if choice not in MENU:
            console.print("[red]Invalid choice[/red]")
            continue
        label, func = MENU[choice]
        if choice == "0":
            console.print("[green]Goodbye[/green]")
            break
        try:
            func()
        except FileNotFoundError as e:
            console.print(f"[red]File not found:[/red] {e}")
        except IsADirectoryError as e:
            console.print(f"[red]Not a file:[/red] {e}")
        except ValueError as e:
            console.print(f"[red]Invalid input:[/red] {e}")
        except Exception as e:
            console.print(f"[red]Error:[/red] {e}")


def cli_dispatch(args: list[str]) -> int:
    """Non-interactive quick modes: file, apk, elf, pe, disasm, secrets, security."""
    if not args:
        return -1
    mode = args[0].lower()
    if len(args) < 2:
        console.print("[red]Missing file argument[/red]")
        return 1
    target = args[1]

    if mode == "file":
        r = analyze_file(target)
        console.print_json(data=r.to_dict())
    elif mode == "apk":
        r = analyze_apk(target)
        out = export_json(r, "apk")
        console.print(f"[green]APK report:[/green] {out}")
    elif mode == "elf":
        console.print_json(data=analyze_elf(target))
    elif mode == "pe":
        console.print_json(data=analyze_pe(target))
    elif mode == "disasm":
        console.print_json(data=disassemble_file(target))
    elif mode == "secrets":
        console.print_json(data=scan_secrets_file(target))
    elif mode == "security":
        r = analyze_apk
