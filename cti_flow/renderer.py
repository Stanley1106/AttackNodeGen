"""Convert an AttackGraph to Mermaid syntax and render it to an image via mmdc."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from cti_flow.models import AttackGraph, AttackNode, EntityType

# ---------------------------------------------------------------------------
# Mermaid shape mapping — each entity type gets a distinctive shape
# ---------------------------------------------------------------------------
_SHAPE_MAP: dict[EntityType, tuple[str, str]] = {
    EntityType.THREAT_ACTOR: ("([", "])"),   # stadium / pill
    EntityType.ACTION:       ("[/", "/]"),   # parallelogram
    EntityType.MALWARE:      ("{{", "}}"),   # hexagon
    EntityType.VULNERABILITY: ("[[", "]]"),  # subroutine
    EntityType.INFRASTRUCTURE: ("[(", ")]"), # cylinder
    EntityType.TARGET:       ("((", "))"),   # double-circle
}


def _sanitize(text: str) -> str:
    """Escape characters that would break Mermaid syntax."""
    text = re.sub(r'["\[\]{}()/\\|<>]', " ", text)
    return re.sub(r"\s+", " ", text).strip()


def _sanitize_id(node_id: str) -> str:
    """Make a node_id safe for Mermaid (no spaces or special chars)."""
    return re.sub(r"[^a-zA-Z0-9_]", "_", node_id)


def _format_node(node: AttackNode) -> str:
    """Return the Mermaid definition line for a single node."""
    open_delim, close_delim = _SHAPE_MAP.get(
        node.entity_type, ("[", "]")
    )
    nid = _sanitize_id(node.node_id)
    label = _sanitize(node.label)
    if node.mitre_tactic:
        tactic = _sanitize(node.mitre_tactic)
        label = f"{label}<br/>{tactic}"
    return f"    {nid}{open_delim}\"{label}\"{close_delim}"


def graph_to_mermaid(graph: AttackGraph) -> str:
    """Convert an ``AttackGraph`` into a Mermaid ``graph TD`` string.

    Parameters
    ----------
    graph:
        Validated attack-flow graph.

    Returns
    -------
    str
        Mermaid diagram source code.
    """
    lines: list[str] = ["graph TD"]

    # -- node definitions ---------------------------------------------------
    for node in graph.nodes:
        lines.append(_format_node(node))

    lines.append("")  # blank separator

    # -- edge definitions ---------------------------------------------------
    for edge in graph.edges:
        src = _sanitize_id(edge.source_id)
        tgt = _sanitize_id(edge.target_id)
        relation = _sanitize(edge.relation)
        lines.append(f"    {src} -->|\"{relation}\"| {tgt}")

    # -- style classes (colour by entity type) ------------------------------
    lines.append("")
    lines.append("    classDef threatActor fill:#e74c3c,stroke:#c0392b,color:#fff;")
    lines.append("    classDef action fill:#3498db,stroke:#2980b9,color:#fff;")
    lines.append("    classDef malware fill:#9b59b6,stroke:#8e44ad,color:#fff;")
    lines.append("    classDef vulnerability fill:#e67e22,stroke:#d35400,color:#fff;")
    lines.append("    classDef infrastructure fill:#1abc9c,stroke:#16a085,color:#fff;")
    lines.append("    classDef target fill:#f1c40f,stroke:#f39c12,color:#333;")

    _CLASS_NAME: dict[EntityType, str] = {
        EntityType.THREAT_ACTOR: "threatActor",
        EntityType.ACTION: "action",
        EntityType.MALWARE: "malware",
        EntityType.VULNERABILITY: "vulnerability",
        EntityType.INFRASTRUCTURE: "infrastructure",
        EntityType.TARGET: "target",
    }

    for node in graph.nodes:
        cls = _CLASS_NAME.get(node.entity_type)
        if cls:
            lines.append(f"    class {_sanitize_id(node.node_id)} {cls};")

    return "\n".join(lines) + "\n"


def _find_mmdc(hint: str = "mmdc") -> str:
    """Locate the mmdc binary, handling Windows npm quirks."""
    # 1. Try shutil.which (works when PATH is correct)
    found = shutil.which(hint)
    if found:
        return found

    # 2. On Windows, npm globals live under %APPDATA%\npm as .cmd files
    if sys.platform == "win32":
        npm_dir = Path(os.environ.get("APPDATA", "")) / "npm"
        for ext in (".cmd", ".ps1", ""):
            candidate = npm_dir / f"mmdc{ext}"
            if candidate.exists():
                return str(candidate)

    # 3. Fall back to the original hint and let subprocess raise if missing
    return hint


def render_image(
    mermaid_source: str,
    output_path: Path,
    *,
    mmdc_path: str | None = None,
    width: int = 2048,
    background: str = "white",
) -> Path:
    """Write *mermaid_source* to a temp ``.mmd`` file and invoke ``mmdc``.

    Parameters
    ----------
    mermaid_source:
        Complete Mermaid diagram text.
    output_path:
        Destination image file (e.g. ``output.png`` or ``output.svg``).
    mmdc_path:
        Path or command name for the Mermaid CLI binary (default ``mmdc``).
    width:
        Pixel width of the rendered image.
    background:
        CSS background colour.

    Returns
    -------
    Path
        Resolved path to the generated image.

    Raises
    ------
    RuntimeError
        If ``mmdc`` exits with a non-zero return code.
    """
    output_path = output_path.resolve()
    mmdc_path = _find_mmdc(mmdc_path or "mmdc")

    # Write to a temp file; delete automatically after render
    with tempfile.NamedTemporaryFile(
        mode="w",
        suffix=".mmd",
        delete=False,
        encoding="utf-8",
    ) as tmp:
        tmp.write(mermaid_source)
        tmp_path = Path(tmp.name)

    try:
        cmd = [
            mmdc_path,
            "-i", str(tmp_path),
            "-o", str(output_path),
            "-w", str(width),
            "-b", background,
        ]
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            check=False,
            shell=True,
        )
        if result.returncode != 0:
            raise RuntimeError(
                f"mmdc exited with code {result.returncode}.\n"
                f"stdout: {result.stdout}\n"
                f"stderr: {result.stderr}"
            )
    finally:
        tmp_path.unlink(missing_ok=True)

    return output_path
