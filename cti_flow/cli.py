"""Typer CLI entry-point for cti-flow."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel

from cti_flow import __version__
from cti_flow.config import Settings
from cti_flow.extractor import build_attack_graph, extract_text, is_url
from cti_flow.renderer import graph_to_mermaid, render_image

app = typer.Typer(
    name="cti-flow",
    help="Extract attack-flow graphs from cyber threat reports and render them as images.",
    add_completion=False,
)

console = Console()


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"[bold green]cti-flow[/] v{__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Optional[bool] = typer.Option(  # noqa: UP007
        None,
        "--version",
        "-v",
        help="Show the version and exit.",
        callback=_version_callback,
        is_eager=True,
    ),
) -> None:
    """cti-flow — turn threat reports into attack-flow diagrams."""


@app.command()
def parse(
    source: str = typer.Argument(
        ...,
        help="Path to a threat report (PDF / TXT) or an HTTP(S) URL.",
    ),
    output: Path = typer.Option(
        Path("output.png"),
        "--output",
        "-o",
        help="Output image file path (e.g. output.png, diagram.svg).",
    ),
    model: Optional[str] = typer.Option(  # noqa: UP007
        None,
        "--model",
        "-m",
        help="Model name (overrides .env / auto-detect).",
    ),
    base_url: Optional[str] = typer.Option(  # noqa: UP007
        None,
        "--base-url",
        help="Custom OpenAI-compatible API base URL.",
    ),
    api_key: Optional[str] = typer.Option(  # noqa: UP007
        None,
        "--api-key",
        help="API key (overrides .env).",
    ),
    mmdc_path: Optional[str] = typer.Option(  # noqa: UP007
        None,
        "--mmdc",
        help="Path to the mermaid-cli (mmdc) binary.",
    ),
    save_mermaid: Optional[Path] = typer.Option(  # noqa: UP007
        None,
        "--save-mmd",
        help="Save the generated Mermaid source to a .mmd file.",
    ),
) -> None:
    """Parse a threat report (file or URL) and generate an attack-flow diagram."""

    # Load settings from .env / env vars
    settings = Settings()

    # 1. Extract text -------------------------------------------------------
    label = source if is_url(source) else str(Path(source))
    console.print(
        Panel(f"[bold]Reading:[/] {label}", title="cti-flow", border_style="cyan")
    )
    try:
        report_text = extract_text(source)
    except Exception as exc:  # noqa: BLE001
        console.print(f"[bold red]Error:[/] {exc}")
        raise typer.Exit(code=1) from exc

    if not report_text.strip():
        console.print("[bold red]Error:[/] No text could be extracted from the source.")
        raise typer.Exit(code=1)

    console.print(
        f"  Extracted [bold]{len(report_text):,}[/] characters of text.\n"
    )

    # 2. LLM extraction -----------------------------------------------------
    console.print("[cyan]Sending report to LLM for entity extraction…[/]")
    try:
        graph = build_attack_graph(
            report_text,
            settings,
            model=model,
            base_url=base_url,
            api_key=api_key,
        )
    except Exception as exc:  # noqa: BLE001
        console.print(f"[bold red]LLM Error:[/] {exc}")
        raise typer.Exit(code=1) from exc

    console.print(
        f"  Extracted [bold green]{len(graph.nodes)}[/] nodes "
        f"and [bold green]{len(graph.edges)}[/] edges.\n"
    )

    # 3. Mermaid generation --------------------------------------------------
    mermaid_src = graph_to_mermaid(graph)

    if save_mermaid:
        save_mermaid.write_text(mermaid_src, encoding="utf-8")
        console.print(f"  Mermaid source saved to [bold]{save_mermaid}[/]\n")

    # 4. Image rendering -----------------------------------------------------
    effective_mmdc = mmdc_path or settings.mmdc_path
    console.print("[cyan]Rendering diagram image…[/]")
    try:
        out = render_image(
            mermaid_src,
            output,
            mmdc_path=effective_mmdc,
            width=settings.output_width,
            background=settings.output_bg,
        )
    except RuntimeError as exc:
        console.print(f"[bold red]Render Error:[/] {exc}")
        raise typer.Exit(code=1) from exc

    console.print(
        Panel(
            f"[bold green]Done![/]\nImage saved to: [underline]{out}[/underline]",
            title="cti-flow",
            border_style="green",
        )
    )


if __name__ == "__main__":
    app()
