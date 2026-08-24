"""MCP server exposing the scan-aggregation and risk-scoring tools so an
external agent/IDE assistant can ask "what would the gate say about this
commit" without going through the full webhook/CI flow. Read-only by
design: this server exposes aggregation and scoring, never the gate
decision's side effects (VCS status posting, waiver creation) or the
RBAC-gated waiver-approval action -- those stay behind the HTTP API with
its RBAC and audit trail. See ARCHITECTURE.md "MCP server".
"""

from __future__ import annotations

import asyncio
import json

from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import TextContent, Tool

from release_gate.agents.deps import build_default_deps
from release_gate.agents.risk_scoring_agent import score_risk
from release_gate.agents.scan_aggregation_agent import aggregate_scans
from release_gate.rag.ingest import ingest_default_corpus

server: Server = Server("devsecops-release-agent")
_deps = build_default_deps()
ingest_default_corpus(_deps.rag_store)


@server.list_tools()
async def list_tools() -> list[Tool]:
    return [
        Tool(
            name="aggregate_scans",
            description=(
                "Aggregate SAST/SCA/secret-scan/container-scan findings for a commit. "
                "Reports which required scanners did not report (fail-closed signal)."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "repo": {"type": "string"},
                    "commit_sha": {"type": "string"},
                    "service": {"type": "string"},
                },
                "required": ["repo", "commit_sha", "service"],
            },
        ),
        Tool(
            name="score_risk",
            description=(
                "Compute the composite risk score for a commit's aggregated findings, "
                "including waiver-precedent context from the RAG store."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "repo": {"type": "string"},
                    "commit_sha": {"type": "string"},
                    "service": {"type": "string"},
                },
                "required": ["repo", "commit_sha", "service"],
            },
        ),
    ]


@server.call_tool()
async def call_tool(name: str, arguments: dict) -> list[TextContent]:
    if name == "aggregate_scans":
        result = aggregate_scans(
            _deps, arguments["repo"], arguments["commit_sha"], arguments["service"]
        )
        return [TextContent(type="text", text=result.model_dump_json(indent=2))]

    if name == "score_risk":
        scan_result = aggregate_scans(
            _deps, arguments["repo"], arguments["commit_sha"], arguments["service"]
        )
        breakdown = score_risk(
            _deps, scan_result.findings, arguments["service"], arguments["commit_sha"]
        )
        payload = breakdown.model_dump()
        payload["all_required_reported"] = scan_result.all_required_reported
        return [TextContent(type="text", text=json.dumps(payload, indent=2, default=str))]

    raise ValueError(f"unknown tool: {name}")


async def _main() -> None:
    async with stdio_server() as (read_stream, write_stream):
        await server.run(read_stream, write_stream, server.create_initialization_options())


def main() -> None:
    asyncio.run(_main())


if __name__ == "__main__":
    main()
