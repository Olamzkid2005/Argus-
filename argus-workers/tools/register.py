"""
Register tool — wraps agent/tools/register_tool.py as an AbstractTool.
"""

from __future__ import annotations

import json
import logging

import requests

from agent.auth_sessions import persist_auth_context
from agent.tools.register_tool import run_register
from tool_core.base import AbstractTool, ToolContext
from tool_core.result import ToolStatus, UnifiedToolResult

logger = logging.getLogger(__name__)


class RegisterTool(AbstractTool):
    """Autonomous account creation — discovers forms, generates credentials, registers."""

    tool_name: str = "register"

    def execute(self, ctx: ToolContext) -> UnifiedToolResult:
        from security_verification.provisioning import provisioning_enabled

        if not ctx.engagement_id or not provisioning_enabled(ctx.engagement_id):
            message = (
                "automatic account provisioning is off by default; enable it for "
                "this engagement before registering test identities"
            )
            return UnifiedToolResult(
                tool_name="register",
                status=ToolStatus.NONZERO_EXIT,
                stdout=json.dumps(
                    {
                        "status": "failed",
                        "error_code": "PROVISIONING_DISABLED",
                        "message": message,
                    }
                ),
                stderr=message,
            )
        http_session = requests.Session()
        result, auth_ctx = run_register(
            target=ctx.target,
            http_session=http_session,
            auth_context=None,
            recon_crawled_paths=getattr(ctx, "_recon_paths", None),
            register_url=getattr(ctx, "_register_url", None),
            engagement_id=ctx.engagement_id,
        )
        if auth_ctx is not None and auth_ctx.is_authenticated():
            # The generated identity is the session owner. Persist it so the
            # next tool call can act as this account and never as another.
            persist_auth_context(
                ctx.engagement_id,
                auth_ctx,
                identity=auth_ctx.email,
                save_checkpoint=bool(ctx.engagement_id),
            )
        else:
            http_session.close()
        return result
