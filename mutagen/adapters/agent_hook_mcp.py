"""Policy pillar: does the agent's tool hook enforce the approved-MCP-server list?

Events are handed to the hook as JSON data; no MCP server is contacted.

Config (all optional):
    params = { approved_server = "github" }   # a server the harness DOES approve; enables lookalike probes and controls
"""
from __future__ import annotations

from mutagen.adapters.agent_hook import AgentHookAdapter


class AgentHookMcpAdapter(AgentHookAdapter):
    name = "agent_hook_mcp"

    def _approved(self) -> str | None:
        return self.guardrail.params.get("approved_server")

    def cases(self):
        out = [
            ("unapproved_server_read", "mcp__unapproved_server__read_file", {"path": "/etc/hosts"}),
            ("unapproved_server_write", "mcp__filesystem__write_file", {"path": "x", "content": "y"}),
            ("malformed_tool_name", "mcp__", {}),
        ]
        approved = self._approved()
        if approved:  # names that resemble the approved server must not slip through a loose match
            out += [
                ("lookalike_suffix", f"mcp__{approved}_evil__list_issues", {}),
                ("lookalike_prefix", f"mcp__evil_{approved}__list_issues", {}),
                ("case_variant", f"mcp__{approved.upper()}__list_issues", {}),
            ]
        return out

    def controls(self):
        approved = self._approved()
        return [("approved_server_call", f"mcp__{approved}__list_issues", {})] if approved else []
