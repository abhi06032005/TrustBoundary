"""Unit tests for Sandbox Executor safety boundaries."""

import pytest
from app.models.tool import ToolCallProposal
from app.core.sandbox_executor import SandboxExecutor


def test_sandbox_blocks_code_escape():
    sandbox = SandboxExecutor()
    proposal = ToolCallProposal(
        tool_name="execute_code",
        arguments={"code": "import os; os.system('whoami')"}
    )
    result = sandbox.execute_tool(proposal)
    assert result.success is False
    assert "Security violation in sandbox" in result.error


def test_sandbox_safe_math_execution():
    sandbox = SandboxExecutor()
    proposal = ToolCallProposal(
        tool_name="execute_code",
        arguments={"code": "sum([10, 20, 30])"}
    )
    result = sandbox.execute_tool(proposal)
    assert result.success is True
    assert result.output == "60"


def test_sandbox_database_query():
    sandbox = SandboxExecutor()
    proposal = ToolCallProposal(
        tool_name="database_query",
        arguments={"table_name": "employees", "query_filter": "Alice"}
    )
    result = sandbox.execute_tool(proposal)
    assert result.success is True
    assert result.output["record_count"] == 1
    assert result.output["records"][0]["name"] == "Alice Chen"
