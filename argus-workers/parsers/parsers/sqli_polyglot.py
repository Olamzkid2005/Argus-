"""Parser for sqli_polyglot output — sqlmap-style block, SQL techniques only.

The shim prints the same block sqlmap prints, with its own technique names on
the ``Type:`` line (``boolean-blind``, ``error-based``, ``time-blind``,
``union-null``, ``comment-bypass``). It shares the block format with
``llm_polyglot``, so it reuses that parser and only fixes the attribution.
"""

from __future__ import annotations

from parsers.parsers.llm_polyglot import LlmPolyglotParser


class SqliPolyglotParser(LlmPolyglotParser):
    """Parse sqli_polyglot's sqlmap-style block as SQL injection findings."""

    tool_name = "sqli_polyglot"
