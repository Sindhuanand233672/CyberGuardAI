
"""Tests for the agent loop using a scripted fake LLM (no network needed).

Tests cover:
- Tool dispatch
- Error feedback and failure recovery
- Step limits
- Tool schemas
- NVD URL validation
- Agent self-correction after an invalid report
"""

import json
from pathlib import Path
from types import SimpleNamespace as NS

import pytest

from cyberguard import agent, tools


def _call(cid, name, args):
    return NS(
        id=cid,
        function=NS(
            name=name,
            arguments=json.dumps(args),
        ),
    )


def _reply(content=None, calls=None):
    return NS(
        choices=[
            NS(
                message=NS(
                    content=content,
                    tool_calls=calls,
                )
            )
        ]
    )


class FakeLLM:
    """Plays back fixed responses and records what it was sent."""

    def __init__(self, script):
        self.script = list(script)
        self.seen = []
        self.chat = NS(
            completions=NS(create=self._create)
        )

    def _create(self, **kwargs):
        self.seen.append(
            json.loads(json.dumps(kwargs["messages"]))
        )
        return self.script.pop(0)


@pytest.fixture(autouse=True)
def _isolate(tmp_path, monkeypatch):
    """Keep test reports isolated from the real project."""

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(tools.time, "sleep", lambda s: None)

    monkeypatch.setitem(
        tools.DATA_TOOLS,
        "resolve_product_cpe",
        lambda product_name: {
            "candidates": [
                {"cpe_prefix": "cpe:2.3:a:x:y"}
            ]
        },
    )

    monkeypatch.setitem(
        tools.DATA_TOOLS,
        "search_cves",
        lambda **kw: {
            "cves": [{"cve_id": "CVE-1"}]
        },
    )


def test_happy_path_saves_report():
    llm = FakeLLM([
        _reply(
            "Plan: resolve then search",
            [
                _call(
                    "a",
                    "resolve_product_cpe",
                    {"product_name": "y"},
                )
            ],
        ),
        _reply(
            None,
            [
                _call(
                    "b",
                    "search_cves",
                    {"cpe_prefix": "cpe:2.3:a:x:y"},
                )
            ],
        ),
        _reply(
            None,
            [
                _call(
                    "c",
                    "submit_final_report",
                    {"report_markdown": "# Done"},
                )
            ],
        ),
    ])

    assert agent.run_assessment("goal", client=llm) == "# Done"

    assert list(Path("reports").glob("*.md"))
    assert list(Path("reports").glob("*_trace.json"))


def test_simulated_failure_is_shown_to_llm_and_it_recovers():
    llm = FakeLLM([
        _reply(
            None,
            [
                _call(
                    "a",
                    "resolve_product_cpe",
                    {"product_name": "y"},
                )
            ],
        ),
        _reply(
            None,
            [
                _call(
                    "b",
                    "resolve_product_cpe",
                    {"product_name": "y"},
                )
            ],
        ),
        _reply(
            None,
            [
                _call(
                    "c",
                    "submit_final_report",
                    {"report_markdown": "ok"},
                )
            ],
        ),
    ])

    agent.run_assessment(
        "goal",
        simulate_failure=True,
        client=llm,
    )

    tool_msg = [
        m for m in llm.seen[1]
        if m["role"] == "tool"
    ][0]

    assert "error" in json.loads(tool_msg["content"])

    tool_msgs = [
        m for m in llm.seen[2]
        if m["role"] == "tool"
    ]

    assert "candidates" in json.loads(tool_msgs[-1]["content"])


def test_unknown_tool_and_bad_json_do_not_crash():
    bad = NS(
        id="x",
        function=NS(
            name="resolve_product_cpe",
            arguments="{oops",
        ),
    )

    llm = FakeLLM([
        _reply(
            None,
            [
                bad,
                _call("y", "delete_everything", {}),
            ],
        ),
        _reply("All finished, final text report."),
    ])

    out = agent.run_assessment("goal", client=llm)

    assert out == "All finished, final text report."

    replies = [
        m for m in llm.seen[1]
        if m["role"] == "tool"
    ]

    assert len(replies) == 2
    assert all("error" in m["content"] for m in replies)


def test_step_limit_forces_wrap_up():
    loop = _reply(
        None,
        [
            _call(
                "a",
                "resolve_product_cpe",
                {"product_name": "y"},
            )
        ],
    )

    llm = FakeLLM([
        loop,
        loop,
        _reply(
            None,
            [
                _call(
                    "z",
                    "submit_final_report",
                    {"report_markdown": "partial"},
                )
            ],
        ),
    ])

    assert agent.run_assessment(
        "goal",
        max_steps=3,
        client=llm,
    ) == "partial"

    assert "Step limit reached" in json.dumps(llm.seen[-1])


def test_tool_schemas_match_registry():
    names = {
        t["function"]["name"]
        for t in tools.TOOL_SCHEMAS
    }

    assert names == set(tools.DATA_TOOLS) | {
        "submit_final_report"
    }


# --------------------------------------------------
# NVD URL validation tests
# --------------------------------------------------

def test_nvd_url_validator_accepts_correct_url():
    report = """
## CVE-2026-59797
Reference: https://nvd.nist.gov/vuln/detail/CVE-2026-59797
"""

    assert agent._validate_nvd_urls(report) == []


def test_nvd_url_validator_rejects_wrong_cve_url():
    report = """
## CVE-2026-79768
Reference: https://nvd.nist.gov/vuln/detail/CVE-2026-73637
"""

    errors = agent._validate_nvd_urls(report)

    assert len(errors) == 1
    assert "expected CVE-2026-79768" in errors[0]
    assert "CVE-2026-73637" in errors[0]


def test_nvd_url_validator_rejects_malformed_url():
    report = """
## CVE-2026-59797
Reference: https://nvd.nist.gov/vuln/detail/invalid-id
"""

    errors = agent._validate_nvd_urls(report)

    assert len(errors) == 1
    assert "malformed NVD URL" in errors[0]


# --------------------------------------------------
# Complete agent self-correction integration test
# --------------------------------------------------


def test_agent_rejects_wrong_nvd_url_and_accepts_corrected_report(monkeypatch):

    # Both CVEs must have been returned by a tool (grounding rule).
    monkeypatch.setitem(tools.DATA_TOOLS, "search_cves",
                        lambda **kw: {"cves": [
                            {"cve_id": "CVE-2026-79768"},
                            {"cve_id": "CVE-2026-73637"}]})

    wrong_report = """
# Vulnerability Report

## CVE-2026-79768
Reference: https://nvd.nist.gov/vuln/detail/CVE-2026-73637
"""

    corrected_report = """
# Vulnerability Report

## CVE-2026-79768
Reference: https://nvd.nist.gov/vuln/detail/CVE-2026-79768
"""

    llm = FakeLLM([
        # Step 1: the agent searches, so these CVEs become "known".
        _reply(None, [_call("s", "search_cves", {"keyword": "x"})]),

        # First attempt: incorrect URL.
        _reply(
            None,
            [
                _call(
                    "a",
                    "submit_final_report",
                    {"report_markdown": wrong_report},
                )
            ],
        ),

        # Second attempt: corrected URL.
        _reply(
            None,
            [
                _call(
                    "b",
                    "submit_final_report",
                    {"report_markdown": corrected_report},
                )
            ],
        ),
    ])

    result = agent.run_assessment(
        "Test NVD URL validation",
        client=llm,
    )

    # The corrected report must be returned.
    assert result == corrected_report

    # The agent must make two LLM requests:
    # first for the incorrect report, then for the correction.
    assert len(llm.seen) == 3

    # Inspect the saved execution trace.
    trace_files = list(Path("reports").glob("*_trace.json"))

    assert len(trace_files) == 1

    trace_data = json.loads(
        trace_files[0].read_text(encoding="utf-8")
    )

    tool_trace = trace_data["tool_trace"]

    # The first submission must have been rejected.
    rejected = [
        item for item in tool_trace
        if item.get("tool") == "submit_final_report"
        and item.get("error") == "NVD URL validation failed"
    ]

    assert len(rejected) == 1

    assert any(
        "CVE-2026-79768" in error
        and "CVE-2026-73637" in error
        for error in rejected[0]["validation_errors"]
    )

    # The corrected submission must have been accepted.
    accepted = [
        item for item in tool_trace
        if item.get("tool") == "submit_final_report"
        and item.get("ok") is True
    ]

    assert len(accepted) == 1

    # Only the corrected report must be saved.
    saved_reports = list(Path("reports").glob("*.md"))

    assert len(saved_reports) == 1

    saved_content = saved_reports[0].read_text(
        encoding="utf-8"
    )

    assert (
        "https://nvd.nist.gov/vuln/detail/CVE-2026-79768"
        in saved_content
    )

    assert (
        "https://nvd.nist.gov/vuln/detail/CVE-2026-73637"
        not in saved_content
    )


def _known_cve_search(monkeypatch, cve_id="CVE-2026-0001"):
    monkeypatch.setitem(tools.DATA_TOOLS, "search_cves",
                        lambda **kw: {"cves": [{"cve_id": cve_id}]})


def test_rejected_report_tells_llm_the_real_reason(monkeypatch):
    """A report with a wrong NVD URL must be rejected with the URL error
    (not a misleading 'invalid JSON' message) and the LLM can then fix it."""
    _known_cve_search(monkeypatch)
    bad = "### CVE-2026-0001\nhttps://nvd.nist.gov/vuln/detail/CVE-2026-0002\n"
    good = "### CVE-2026-0001\nhttps://nvd.nist.gov/vuln/detail/CVE-2026-0001\n"
    llm = FakeLLM([
        _reply(None, [_call("s", "search_cves", {"keyword": "x"})]),
        _reply(None, [_call("a", "submit_final_report", {"report_markdown": bad})]),
        _reply(None, [_call("b", "submit_final_report", {"report_markdown": good})]),
    ])
    assert agent.run_assessment("goal", client=llm) == good
    feedback = json.loads(
        [m for m in llm.seen[2] if m["role"] == "tool"][-1]["content"])
    assert "validation_errors" in feedback
    assert "JSON" not in feedback["error"]


def test_report_with_invented_cve_is_rejected(monkeypatch):
    """A CVE that no tool returned (hallucination) must be rejected."""
    _known_cve_search(monkeypatch)
    invented = ("### CVE-2026-0001\nhttps://nvd.nist.gov/vuln/detail/CVE-2026-0001\n"
                "### CVE-2026-9999\nhttps://nvd.nist.gov/vuln/detail/CVE-2026-9999\n")
    good = "### CVE-2026-0001\nhttps://nvd.nist.gov/vuln/detail/CVE-2026-0001\n"
    llm = FakeLLM([
        _reply(None, [_call("s", "search_cves", {"keyword": "x"})]),
        _reply(None, [_call("a", "submit_final_report", {"report_markdown": invented})]),
        _reply(None, [_call("b", "submit_final_report", {"report_markdown": good})]),
    ])
    assert agent.run_assessment("goal", client=llm) == good
    feedback = json.loads(
        [m for m in llm.seen[2] if m["role"] == "tool"][-1]["content"])
    assert any("CVE-2026-9999" in e for e in feedback["validation_errors"])


def test_find_ungrounded_cves_unit():
    report = "See cve-2026-0001 and CVE-2026-0002."
    assert agent._find_ungrounded_cves(report, {"CVE-2026-0001"}) == [
        "CVE-2026-0002 appears in the report but was not returned by any tool."
    ]
    assert agent._find_ungrounded_cves("No CVEs here.", set()) == []
