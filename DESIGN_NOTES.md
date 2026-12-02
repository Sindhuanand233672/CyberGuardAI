# CyberGuard AI — Design Notes

## 1. Problem
Researching a software product's vulnerabilities means checking several public
sources (NVD for the CVE details, CISA KEV for real-world exploitation, EPSS for
exploitation probability) and judging which findings matter most. Doing this by
hand is repetitive and knowledge-intensive: a good fit for an autonomous agent.

## 2. Approach: a tool-calling agent loop
The agent is a Think → Act → Observe loop using LLM function calling:
1. The LLM receives the goal and the tool descriptions.
2. It states a short plan and requests a tool call.
3. Python runs the tool and returns the result (or the error) to the LLM.
4. The LLM decides the next step, until it calls `submit_final_report`.

All decisions (product identification, tool order, retries, prioritisation,
report content) are made by the LLM. Python contains no plan, no product
mapping and no priority formula. I deliberately removed those from an earlier
version, which used a fixed pipeline and rule-based scoring and therefore did
not meet the "autonomous reasoning" requirement.

## 3. Key design decisions
- **Plain Python + OpenAI-compatible SDK instead of a framework.** The loop is
  about 100 lines and fully inspectable. A framework (LangGraph) would add
  abstraction without adding capability at this size.
- **Provider-agnostic.** Only `OPENAI_BASE_URL` and `OPENAI_MODEL` change to
  use another OpenAI-compatible provider.
- **Generic tools.** The `resolve_product_cpe` tool searches NVD for CPE
  identifiers matching the requested product. Its results depend on the
  product records available in NVD, rather than a hard-coded product list.
- **Evidence-grounded.** The prompt forbids invented data; the tools return
  structured facts; the report must list data gaps.
- **Read-only by construction.** Only read-only tools exist.

## 4. Failure handling
Tool exceptions are caught and returned to the LLM as an error with a hint.
The LLM then chooses: retry (transient), change approach (e.g. keyword search
if a CPE fails), or proceed with partial data and document the gap. A step
limit prevents endless loops. `--simulate-failure` forces the first tool call to
fail so the recovery behaviour can be demonstrated on demand.

This process is dynamic: the next action is not predetermined by a fixed sequence. The LLM selects it using the goal, available tool descriptions, and observations received so far.

## 5. Safety
- Read-only tools; unknown tool names rejected.
- Prompt-injection defence: tool output is declared untrusted data.
- Step limit and forced wrap-up.

## 6. Limitations
- Quality and tool-use efficiency depend on the chosen LLM.
- Non-deterministic output between runs.
- Nested NVD configuration logic is not fully evaluated.
- No memory across runs; no check of a user's actual installed versions.

## 7. Next steps
Persistent investigation history; a human-in-the-loop approval step before
long investigations; asset inventory input to check specific versions; a
LangGraph version with parallel tool calls; evaluation set to compare models.
