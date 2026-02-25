"""Text extraction (PDF / TXT / URL) and LLM-based attack-graph generation."""

from __future__ import annotations

from pathlib import Path
from urllib.parse import urlparse

import fitz  # PyMuPDF
import requests
from bs4 import BeautifulSoup

from cti_flow.config import Settings
from cti_flow.models import AttackGraph

# ---------------------------------------------------------------------------
# System prompt
# ---------------------------------------------------------------------------
SYSTEM_PROMPT = """\
You are a CTI analyst. Extract entities and relationships from the threat report as a structured attack-flow graph.

Entity rules:
- node_id: unique snake_case id (e.g. actor_kimsuky, malware_cobalt_strike)
- entity_type: ThreatActor | Action | Malware | Vulnerability | Infrastructure | Target
- label: concise noun phrase, 2-6 words. Descriptive but NOT a full sentence.
  GOOD: "Spear Phishing Email", "Cobalt Strike Beacon", "Deepfake ID Forgery", "C2 Server 185.x.x.x"
  BAD:  "An APT group known for using generative AI technologies to create deepfakes"
- description: one-sentence explanation (for reference, not displayed on graph)
- mitre_tactic: optional tactic ID (e.g. "TA0001")

COMPLETENESS — extract ALL technical details:
- Every specific tool, malware, technique, CVE, protocol, domain, IP, and file name mentioned
- Prefer MORE granular nodes over fewer generic ones
- Example: extract "Deepfake Voice Call" and "Forged ID Document" as separate Action nodes, not a single "Social Engineering" node

Edge rules — be precise with directionality and semantics:
- Actor "uses" Tool/Malware/Technique (not "targets")
- Actor "targets" Victim/Organization
- Malware "exploits" Vulnerability
- Malware "communicates_with" C2 Infrastructure
- Action "delivers" Malware (e.g. phishing delivers payload)
- Malware "drops" / "downloads" other Malware
- Actor "exfiltrates_to" Infrastructure
- Actor/Malware "forges" fake documents or identities
- Actor "impersonates" a person or organization
- Action "delivers_via" a channel (e.g. email, messaging app)
- source_id/target_id must reference valid node_ids

STRICT RULES:
1. NO ORPHAN NODES. Every entity MUST connect to the graph with at least one edge.
2. You MUST extract the Initial Access method and the true human/organizational Targets.
3. Preserve the full attack chain: Initial Access -> Execution -> Persistence -> Impact.

Return the complete graph."""


# ---------------------------------------------------------------------------
# Text extraction
# ---------------------------------------------------------------------------

def is_url(source: str) -> bool:
    """Return True if *source* looks like an HTTP(S) URL."""
    try:
        parsed = urlparse(source)
        return parsed.scheme in ("http", "https")
    except Exception:  # noqa: BLE001
        return False


def extract_text_from_url(url: str) -> str:
    """Fetch a web page and return its visible text."""
    resp = requests.get(url, timeout=30, headers={"User-Agent": "cti-flow/0.1"})
    resp.raise_for_status()
    soup = BeautifulSoup(resp.text, "html.parser")

    for tag in soup(["script", "style", "nav", "footer", "header"]):
        tag.decompose()

    return soup.get_text(separator="\n", strip=True)


def extract_text(source: str | Path) -> str:
    """Extract plain text from a PDF, TXT file, or URL."""
    if isinstance(source, str) and is_url(source):
        return extract_text_from_url(source)

    file_path = Path(source)
    if not file_path.exists():
        raise FileNotFoundError(f"File not found: {file_path}")

    suffix = file_path.suffix.lower()
    if suffix == ".pdf":
        return _extract_pdf(file_path)
    if suffix == ".txt":
        return file_path.read_text(encoding="utf-8")

    raise ValueError(
        f"Unsupported file type '{suffix}'. Only .pdf, .txt, and URLs are supported."
    )


def _extract_pdf(file_path: Path) -> str:
    """Extract text from every page of a PDF using PyMuPDF."""
    text_parts: list[str] = []
    with fitz.open(file_path) as doc:  # type: ignore[arg-type]
        for page in doc:
            text_parts.append(page.get_text())
    return "\n".join(text_parts)


# ---------------------------------------------------------------------------
# LLM graph extraction
# ---------------------------------------------------------------------------

def build_attack_graph(
    report_text: str,
    settings: Settings | None = None,
    *,
    model: str | None = None,
    base_url: str | None = None,
    api_key: str | None = None,
) -> AttackGraph:
    """Send *report_text* to the LLM and return a validated AttackGraph.

    Parameters
    ----------
    report_text:
        The raw text of the threat report.
    settings:
        Settings instance. Created with defaults if *None*.
    model, base_url, api_key:
        CLI overrides — take priority over *settings*.
    """
    import instructor
    from openai import OpenAI

    if settings is None:
        settings = Settings()

    # CLI overrides > Settings
    effective_model = model or settings.resolved_model
    effective_url = base_url or settings.resolved_base_url
    effective_key = api_key or settings.resolved_api_key

    if not effective_model:
        raise RuntimeError(
            "No model configured. Set LLM_MODEL in .env or pass --model."
        )
    if not effective_key and not effective_url:
        raise RuntimeError(
            "No API key or base URL configured.\n"
            "Set OPENAI_API_KEY / GEMINI_API_KEY in .env, or pass --api-key / --base-url.\n"
            "See .env.example for details."
        )

    # Truncate
    if len(report_text) > settings.max_chars:
        report_text = report_text[: settings.max_chars] + "\n[... truncated ...]"

    client = instructor.from_openai(
        OpenAI(base_url=effective_url, api_key=effective_key),
        mode=instructor.Mode.JSON,
    )

    graph: AttackGraph = client.chat.completions.create(
        model=effective_model,
        response_model=AttackGraph,
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": report_text},
        ],
        max_retries=3,
    )

    return graph
