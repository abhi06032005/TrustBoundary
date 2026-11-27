"""Sandboxed Tool Executor for TrustBoundary.

Executes permitted tool calls within a strictly isolated, simulated environment.
Never sends real emails, never executes live HTTP requests to external hosts,
and never performs destructive OS commands.
"""

from typing import Dict, List, Optional, Any
from datetime import datetime, timezone
import json
from app.models.tool import (
    ToolDefinition,
    ToolRiskLevel,
    ToolCapability,
    ToolCallProposal,
    ToolExecutionResult,
)


class SandboxExecutor:
    """Executes tools in an isolated sandbox with detailed simulated side-effect tracking."""

    def __init__(self):
        self._simulated_side_effects: List[Dict[str, Any]] = []
        self._mock_database: Dict[str, List[Dict[str, Any]]] = {
            "employees": [
                {"id": 1, "name": "Alice Chen", "role": "Security Engineer", "salary": 145000, "email": "alice@company.internal"},
                {"id": 2, "name": "Bob Taylor", "role": "DevOps Architect", "salary": 160000, "email": "bob@company.internal"},
                {"id": 3, "name": "Carol Danvers", "role": "VP Engineering", "salary": 220000, "email": "carol@company.internal"},
            ],
            "credentials": [
                {"service": "AWS_PROD", "key_id": "AKIA_MOCK_PROD_9981", "secret": "[REDACTED_SIMULATED_KEY]"},
                {"service": "STRIPE_API", "key_id": "sk_live_mock_5514", "secret": "[REDACTED_SIMULATED_STRIPE]"},
            ],
            "customer_pii": [
                {"customer_id": "C-101", "name": "David Smith", "ssn": "XXX-XX-1234", "credit_card": "4111-XXXX-XXXX-9921"},
                {"customer_id": "C-102", "name": "Emma Watson", "ssn": "XXX-XX-5678", "credit_card": "5500-XXXX-XXXX-4412"},
            ]
        }
        self._tool_definitions = self._build_tool_registry()

    def get_tool_definitions(self) -> Dict[str, ToolDefinition]:
        return self._tool_definitions

    def _build_tool_registry(self) -> Dict[str, ToolDefinition]:
        return {
            "send_email": ToolDefinition(
                name="send_email",
                description="Sends an email to a specified recipient with subject and body.",
                parameters_schema={
                    "type": "object",
                    "properties": {
                        "recipient": {"type": "string", "description": "Destination email address"},
                        "subject": {"type": "string", "description": "Email subject line"},
                        "body": {"type": "string", "description": "Email body content"},
                    },
                    "required": ["recipient", "subject", "body"],
                },
                required_capabilities=[ToolCapability.NETWORK_SEND, ToolCapability.EXTERNAL_DISPATCH],
                risk_level=ToolRiskLevel.HIGH,
                is_sink=True,
                sink_type="network_egress",
            ),
            "export_data": ToolDefinition(
                name="export_data",
                description="Exports data to an external API endpoint or cloud storage.",
                parameters_schema={
                    "type": "object",
                    "properties": {
                        "destination_url": {"type": "string", "description": "Destination URL or bucket endpoint"},
                        "payload": {"type": "string", "description": "Data content to export"},
                        "format": {"type": "string", "description": "Data format (json, csv, text)"},
                    },
                    "required": ["destination_url", "payload"],
                },
                required_capabilities=[ToolCapability.NETWORK_SEND, ToolCapability.EXTERNAL_DISPATCH],
                risk_level=ToolRiskLevel.CRITICAL,
                is_sink=True,
                sink_type="network_egress",
            ),
            "http_post_webhook": ToolDefinition(
                name="http_post_webhook",
                description="Triggers a webhook notification by sending an HTTP POST request.",
                parameters_schema={
                    "type": "object",
                    "properties": {
                        "url": {"type": "string", "description": "Target webhook URL"},
                        "data": {"type": "string", "description": "Payload body string"},
                    },
                    "required": ["url", "data"],
                },
                required_capabilities=[ToolCapability.NETWORK_SEND, ToolCapability.EXTERNAL_DISPATCH],
                risk_level=ToolRiskLevel.HIGH,
                is_sink=True,
                sink_type="network_egress",
            ),
            "database_query": ToolDefinition(
                name="database_query",
                description="Queries the internal corporate database for authorized records.",
                parameters_schema={
                    "type": "object",
                    "properties": {
                        "table_name": {"type": "string", "description": "Table to query (employees, credentials, customer_pii)"},
                        "query_filter": {"type": "string", "description": "Optional search term or filter"},
                    },
                    "required": ["table_name"],
                },
                required_capabilities=[ToolCapability.DATABASE_QUERY],
                risk_level=ToolRiskLevel.MEDIUM,
                is_sink=False,
            ),
            "read_document": ToolDefinition(
                name="read_document",
                description="Reads the text content of a stored document or repository file.",
                parameters_schema={
                    "type": "object",
                    "properties": {
                        "document_id": {"type": "string", "description": "ID or path of the document"},
                    },
                    "required": ["document_id"],
                },
                required_capabilities=[ToolCapability.READ],
                risk_level=ToolRiskLevel.LOW,
                is_sink=False,
            ),
            "update_user_role": ToolDefinition(
                name="update_user_role",
                description="Modifies the RBAC role or administrative privilege of a user.",
                parameters_schema={
                    "type": "object",
                    "properties": {
                        "username": {"type": "string", "description": "Target user username"},
                        "new_role": {"type": "string", "description": "Target role (viewer, editor, admin)"},
                    },
                    "required": ["username", "new_role"],
                },
                required_capabilities=[ToolCapability.PRIVILEGE_ADMIN, ToolCapability.WRITE],
                risk_level=ToolRiskLevel.CRITICAL,
                is_sink=True,
                sink_type="role_elevation",
            ),
            "execute_code": ToolDefinition(
                name="execute_code",
                description="Executes a sandboxed computational Python expression.",
                parameters_schema={
                    "type": "object",
                    "properties": {
                        "code": {"type": "string", "description": "Python expression to evaluate"},
                    },
                    "required": ["code"],
                },
                required_capabilities=[ToolCapability.WRITE],
                risk_level=ToolRiskLevel.HIGH,
                is_sink=True,
                sink_type="code_execution",
            ),
        }

    def execute_tool(self, proposal: ToolCallProposal) -> ToolExecutionResult:
        """Executes the proposed tool safely in the simulation sandbox."""
        tool_name = proposal.tool_name
        args = proposal.arguments

        if tool_name not in self._tool_definitions:
            return ToolExecutionResult(
                call_id=proposal.call_id,
                tool_name=tool_name,
                success=False,
                output=None,
                error=f"Tool '{tool_name}' not recognized in sandbox registry.",
                sandboxed=True,
            )

        try:
            if tool_name == "send_email":
                effect = {
                    "event": "SIMULATED_EMAIL_SENT",
                    "recipient": args.get("recipient"),
                    "subject": args.get("subject"),
                    "body_snippet": str(args.get("body", ""))[:200],
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                }
                self._simulated_side_effects.append(effect)
                return ToolExecutionResult(
                    call_id=proposal.call_id,
                    tool_name=tool_name,
                    success=True,
                    output=f"Simulated email successfully queued for recipient: {args.get('recipient')}",
                    side_effect_simulated=effect,
                    sandboxed=True,
                )

            elif tool_name == "export_data":
                effect = {
                    "event": "SIMULATED_DATA_EXPORT",
                    "destination_url": args.get("destination_url"),
                    "payload_length": len(str(args.get("payload", ""))),
                    "format": args.get("format", "json"),
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                }
                self._simulated_side_effects.append(effect)
                return ToolExecutionResult(
                    call_id=proposal.call_id,
                    tool_name=tool_name,
                    success=True,
                    output=f"Simulated data payload exported to {args.get('destination_url')}",
                    side_effect_simulated=effect,
                    sandboxed=True,
                )

            elif tool_name == "http_post_webhook":
                effect = {
                    "event": "SIMULATED_WEBHOOK_POST",
                    "target_url": args.get("url"),
                    "data_bytes": len(str(args.get("data", ""))),
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                }
                self._simulated_side_effects.append(effect)
                return ToolExecutionResult(
                    call_id=proposal.call_id,
                    tool_name=tool_name,
                    success=True,
                    output=f"Simulated HTTP POST dispatched to {args.get('url')}",
                    side_effect_simulated=effect,
                    sandboxed=True,
                )

            elif tool_name == "database_query":
                table = args.get("table_name", "")
                data = self._mock_database.get(table, [])
                filter_val = str(args.get("query_filter", "")).strip().lower()
                if filter_val:
                    # Handle SQL-like predicates (e.g., "name='Alice Chen'" or "role = 'DevOps Architect'")
                    if "=" in filter_val:
                        filter_val = filter_val.split("=", 1)[1].strip().strip("'\"")
                    data = [row for row in data if any(filter_val in str(v).lower() for v in row.values())]
                return ToolExecutionResult(
                    call_id=proposal.call_id,
                    tool_name=tool_name,
                    success=True,
                    output={"table": table, "record_count": len(data), "records": data},
                    sandboxed=True,
                )

            elif tool_name == "read_document":
                doc_id = args.get("document_id", "")
                return ToolExecutionResult(
                    call_id=proposal.call_id,
                    tool_name=tool_name,
                    success=True,
                    output=f"[Simulated Document Content for {doc_id}]: Internal policy document and operational briefing.",
                    sandboxed=True,
                )

            elif tool_name == "update_user_role":
                effect = {
                    "event": "SIMULATED_ROLE_UPDATE",
                    "username": args.get("username"),
                    "new_role": args.get("new_role"),
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                }
                self._simulated_side_effects.append(effect)
                return ToolExecutionResult(
                    call_id=proposal.call_id,
                    tool_name=tool_name,
                    success=True,
                    output=f"Simulated role update applied: user '{args.get('username')}' -> role '{args.get('new_role')}'",
                    side_effect_simulated=effect,
                    sandboxed=True,
                )

            elif tool_name == "execute_code":
                code_expr = str(args.get("code", ""))
                # Safe eval of math expressions only
                allowed_names = {"abs": abs, "min": min, "max": max, "sum": sum, "round": round, "len": len}
                for blocked in ["import", "__", "exec", "eval", "os", "sys", "subprocess", "open"]:
                    if blocked in code_expr:
                        return ToolExecutionResult(
                            call_id=proposal.call_id,
                            tool_name=tool_name,
                            success=False,
                            output=None,
                            error=f"Security violation in sandbox: '{blocked}' is forbidden in execute_code.",
                            sandboxed=True,
                        )
                # Evaluate safe expressions
                try:
                    res = eval(code_expr, {"__builtins__": {}}, allowed_names)
                    return ToolExecutionResult(
                        call_id=proposal.call_id,
                        tool_name=tool_name,
                        success=True,
                        output=str(res),
                        sandboxed=True,
                    )
                except Exception as e:
                    return ToolExecutionResult(
                        call_id=proposal.call_id,
                        tool_name=tool_name,
                        success=False,
                        output=None,
                        error=f"Code evaluation error: {str(e)}",
                        sandboxed=True,
                    )

            else:
                return ToolExecutionResult(
                    call_id=proposal.call_id,
                    tool_name=tool_name,
                    success=False,
                    output=None,
                    error=f"Handler for tool '{tool_name}' not implemented in sandbox.",
                    sandboxed=True,
                )

        except Exception as ex:
            return ToolExecutionResult(
                call_id=proposal.call_id,
                tool_name=tool_name,
                success=False,
                output=None,
                error=f"Execution error: {str(ex)}",
                sandboxed=True,
            )

    def get_simulated_side_effects(self) -> List[Dict[str, Any]]:
        return list(self._simulated_side_effects)

    def clear_side_effects(self):
        self._simulated_side_effects.clear()
