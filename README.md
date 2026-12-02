# CyberGuard AI — Autonomous Vulnerability Research Agent

CyberGuard AI is an autonomous AI agent that researches software vulnerabilities using public cybersecurity databases.

You provide a goal in plain English, such as **"Investigate Apache HTTP Server vulnerabilities"**, and the LLM independently decides how to investigate it. It determines which product to research, selects the tools and arguments, decides the order of actions, handles tool failures, and prioritizes the findings based on the available evidence.

The agent then generates a structured Markdown security report.

**CyberGuard AI is strictly read-only.** It does not scan, probe, or exploit any system. It only retrieves information from public vulnerability databases.

![CyberGuard AI Architecture](architecture.png)

## How It Is Autonomous

| Requirement | How It Is Met |
|---|---|
| Perceives its environment | Retrieves live information from NVD (CVEs and CPE), CISA KEV, and FIRST EPSS APIs. |
| Reasons about goals | The LLM interprets the user's goal, creates a plan, and selects its next action through function calling. |
| Takes independent action | The LLM chooses the tools and arguments; Python executes the requested tools. |
| Minimal human supervision | One command starts an investigation and produces a final report without requiring manual approval between steps. |
| No fixed execution pipeline | The LLM dynamically selects tools, arguments, and investigation order instead of following a predetermined sequence. |
| Failure recovery | Tool errors are returned to the LLM, which decides whether to retry, change its approach, or continue with partial information. |

The core implementation is a **Think → Act → Observe** loop in `cyberguard/agent.py`.

During execution, the agent displays its plan, selected tool calls, arguments, observations, and final response. It also saves a JSON execution trace for later inspection.

## Tools Available to the LLM

The tools are implemented in `cyberguard/tools.py`.

| Tool | Purpose |
|---|---|
| `resolve_product_cpe` | Searches NVD for CPE identifiers matching the requested product. Results depend on the product records available in NVD. |
| `search_cves` | Retrieves CVE information, including descriptions, CVSS scores, and affected version ranges. |
| `check_cisa_kev` | Checks whether the CVEs appear in CISA's Known Exploited Vulnerabilities catalogue. |
| `get_epss_scores` | Retrieves EPSS scores, which estimate the probability of exploitation in the next 30 days. |
| `submit_final_report` | Submits the completed Markdown report and ends the investigation. |

## Safety Rails

- Only read-only tools are available.
- Unknown tool names are rejected.
- A maximum step limit (`--max-steps`, default 12) prevents endless execution.
- On the final allowed step, the agent is instructed to complete its investigation.
- Tool outputs are treated as untrusted data. The system prompt instructs the LLM not to follow instructions contained in vulnerability descriptions or other retrieved content.
- The agent is instructed to use tool results as evidence and disclose missing information rather than inventing facts.

## Installation

**Requirements:**
- Python 3.10 or later
- Internet connection
- An API key for an OpenAI-compatible LLM provider

### Windows (Command Prompt)

```cmd
py -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env
```

### macOS / Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

### Configure Environment Variables

Edit the `.env` file and provide your API credentials.

Example using an OpenAI-compatible API:

```env
OPENAI_API_KEY=your_api_key_here
OPENAI_MODEL=your_model_name
```

### Using Google Gemini

CyberGuard AI also supports OpenAI-compatible providers such as Google Gemini.

Example configuration:

```env
OPENAI_API_KEY=your_gemini_api_key
OPENAI_BASE_URL=https://generativelanguage.googleapis.com/v1beta/openai/
OPENAI_MODEL=gemini-3.5-flash-lite
```

The model name above is the configuration used for the project's successful Gemini test runs. Other compatible models may also be used.

Optional:

```env
NVD_API_KEY=your_nvd_api_key
```

An NVD API key can help increase the NVD API rate limit.

**Important:** Never commit your `.env` file or expose your API keys. The `.env` file is included in `.gitignore`.

## Usage

Run an investigation by providing a goal:

```bash
python main.py "Investigate Apache HTTP Server vulnerabilities"
```

Other example goals:

```bash
python main.py "What are the most dangerous recent OpenSSL vulnerabilities?"
```

```bash
python main.py "Investigate nginx vulnerabilities" --max-steps 15
```

### Demonstrating Failure Recovery

To demonstrate the agent's recovery mechanism, use:

```bash
python main.py "Investigate Apache HTTP Server vulnerabilities" --simulate-failure
```

This option deliberately causes the first tool call to fail. The error is returned to the LLM, allowing it to decide how to recover and continue the investigation.

### Generated Files

Investigation outputs are saved in the `reports/` directory.

| File | Description |
|---|---|
| `assessment_<time>.md` | Final vulnerability research report. |
| `assessment_<time>_trace.json` | Execution trace containing tool calls, observations, results, and execution status. |

## Tests

Run the automated tests using:

```bash
pip install pytest
python -m pytest -q
```

The tests use a scripted fake LLM and mocked API responses, so they do not require a live API key or internet connection.

They verify:
- Agent execution and tool-calling loop.
- Tool execution and response handling.
- Error feedback and failure recovery.
- Response parsing and report submission.

## Project Structure

```text
CyberGuardAI/
│
├── main.py
├── .env.example
├── .gitignore
├── requirements.txt
├── README.md
├── DESIGN_NOTES.md
├── architecture.mmd
├── architecture.png
│
├── cyberguard/
│   ├── __init__.py
│   ├── agent.py
│   └── tools.py
│
├── tests/
│   ├── __init__.py
│   ├── test_agent_loop.py
│   └── test_tools.py
│
├── samples/
│   ├── normal_run.txt
│   ├── failure_recovery.txt
│   └── sample_report.md
│
└── reports/
    └── Generated reports and execution traces
```

## Evidence the agent is autonomous (not hard-coded)

The `samples/` folder contains real runs with live NVD, CISA and EPSS data:

| Run | What it shows |
|---|---|
| `normal_run.txt` | Apache HTTP Server: the LLM plans, picks tools and writes the report |
| `nginx_run.txt` | A different product with no code changes. The agent's first CPE returned 0 results, so it searched again and found the right one |
| `failure_recovery.txt` | First tool call forced to fail (`--simulate-failure`); the agent adapts and finishes |
| Bad input | A non-existent product: the agent finds nothing relevant and reports that honestly |

Quick ways to check it is not scripted:
1. Run the same goal twice. The tool order and the wording differ.
2. Run any product name. No product list exists in the code.
3. Run with `--simulate-failure`. Recovery happens by LLM reasoning, not by a fixed retry rule.

## Output validation (guardrails on the LLM)

The LLM writes the report, but Python checks it before accepting it:
- **NVD URL check:** each NVD link must match its CVE ID.
- **Grounding check:** every CVE ID in the report must have been returned by a tool in this run. This blocks invented or remembered CVEs.
- If validation fails, the exact errors are sent back to the LLM, which must fix them and resubmit.

## Limitations

- Report quality and tool-selection efficiency depend on the LLM being used.
- NVD CPE matching can contain nested configuration conditions. Extracted affected-version ranges should be verified against vendor advisories before making production security decisions.
- Public APIs may have rate limits, network delays, or temporary outages.
- The agent researches publicly available vulnerability information. It cannot determine whether a particular user's installed system is affected without asset and version information.
- LLM-generated reports are non-deterministic, so different runs may produce different investigation paths, rankings, or wording.

## Future Improvements

- Persistent investigation history across sessions.
- Asset inventory integration for checking specific installed versions.
- Optional human approval for extended investigations.
- Parallel tool execution.
- Evaluation datasets for comparing different LLM models.
