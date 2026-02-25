# CTI-Flow

A CLI tool that reads cyber threat reports (PDF, TXT, or URL), extracts the attack narrative using an LLM, and renders a Mermaid.js attack-flow diagram as an image.

## Prerequisites

- **Python** >= 3.10
- **Node.js** >= 16
- **mermaid-cli** — `npm install -g @mermaid-js/mermaid-cli`

## Installation

```bash
git clone https://github.com/your-username/cti-flow.git
cd cti-flow
pip install -r requirements.txt
```

Or install as a package (creates a `cti-flow` command):

```bash
pip install .
```

## Configuration

Copy `.env.example` to `.env` and set your API key:

```bash
cp .env.example .env
```

```env
# Pick one:
GEMINI_API_KEY=AIzaSy...          # Google Gemini
OPENAI_API_KEY=sk-...             # OpenAI

# Or use a local model (Ollama, vLLM, etc.):
LLM_BASE_URL=http://localhost:11434/v1
OPENAI_API_KEY=ollama
LLM_MODEL=qwen2.5-coder:7b
```

All settings can also be passed as CLI flags, which override `.env` values.

| Setting | Env var | CLI flag | Default |
|---|---|---|---|
| API key | `OPENAI_API_KEY` or `GEMINI_API_KEY` | `--api-key` | — |
| API base URL | `LLM_BASE_URL` | `--base-url` | auto-detected |
| Model | `LLM_MODEL` | `--model` | auto-detected |
| Max input chars | `MAX_CHARS` | — | `15000` |
| mmdc path | `MMDC_PATH` | `--mmdc` | `mmdc` |

## Usage

```bash
# From a file
python -m cti_flow parse report.pdf -o output.png

# From a URL
python -m cti_flow parse "https://example.com/threat-report" -o output.png

# With explicit flags (overrides .env)
python -m cti_flow parse report.txt -o graph.svg \
    --base-url http://localhost:11434/v1 \
    --api-key ollama \
    --model qwen2.5-coder:7b

# Save the intermediate Mermaid source
python -m cti_flow parse report.pdf -o out.png --save-mmd diagram.mmd
```

### Options

| Option | Default | Description |
|---|---|---|
| `-o`, `--output` | `output.png` | Output image path (`.png`, `.svg`, `.pdf`) |
| `-m`, `--model` | auto | Model name |
| `--base-url` | auto | OpenAI-compatible API base URL |
| `--api-key` | auto | API key |
| `--mmdc` | `mmdc` | Path to the `mmdc` binary |
| `--save-mmd` | — | Also save the Mermaid `.mmd` source |
| `-v`, `--version` | — | Print version and exit |

## Project structure

```
cti-flow/
├── .env.example          # example configuration
├── .gitignore
├── pyproject.toml         # pip install . support
├── requirements.txt
├── README.md
└── cti_flow/
    ├── __init__.py        # package version
    ├── __main__.py        # python -m cti_flow
    ├── config.py          # centralized settings (.env + env vars)
    ├── models.py          # Pydantic V2 schemas
    ├── extractor.py       # text extraction + LLM graph building
    ├── renderer.py        # Mermaid syntax + mmdc rendering
    └── cli.py             # Typer CLI
```

## Entity types and diagram legend

| Entity Type | Shape | Colour |
|---|---|---|
| ThreatActor | Stadium | Red |
| Action | Parallelogram | Blue |
| Malware | Hexagon | Purple |
| Vulnerability | Subroutine | Orange |
| Infrastructure | Cylinder | Teal |
| Target | Double-circle | Yellow |

## Troubleshooting

- **`mmdc` not found** — `npm install -g @mermaid-js/mermaid-cli`
- **API key error** — check `.env` or pass `--api-key` explicitly
- **PDF extracts nothing** — the PDF may be image-based; convert to text first
- **Too few nodes** — try a more capable model with `--model gpt-4o`

## License

MIT
