"""
Login tool — wraps agent/tools/login_tool.py as an AbstractTool.
"""

from __future__ import annotations

import logging

import requests

from agent.auth_sessions import persist_auth_context
from agent.tools.login_tool import run_login
from tool_core.base import AbstractTool, ToolContext
from tool_core.result import UnifiedToolResult

logger = logging.getLogger(__name__)


class LoginTool(AbstractTool):
    """Autonomous login — discovers forms, submits credentials, captures session."""

    tool_name: str = "login"

    def execute(self, ctx: ToolContext) -> UnifiedToolResult:
        email = getattr(ctx, "_email", None)
        password = getattr(ctx, "_password", None)
        login_url = getattr(ctx, "_login_url", None)
        http_session = requests.Session()
        result, auth_ctx = run_login(
            target=ctx.target,
            http_session=http_session,
            auth_context=None,
            email=email,
            password=password,
            recon_crawled_paths=getattr(ctx, "_recon_paths", None),
            login_url=login_url,
        )
        if auth_ctx is not None and auth_ctx.is_authenticated():
            # Persist into the identity-scoped store (and encrypted checkpoint
            # for a sibling process) so the next tool call can use this
            # identity's session without mixing it with another login.
            persist_auth_context(
                ctx.engagement_id,
                auth_ctx,
                identity=auth_ctx.email or email,
                save_checkpoint=bool(ctx.engagement_id),
            )
        else:
            http_session.close()
        return result
