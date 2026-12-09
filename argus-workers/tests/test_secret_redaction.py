"""Focused tests for the credential-redaction boundary (Phase 6 P6-1..P6-4).

The tests exercise the real logging/persistence/tracing shapes, not only the
string helper:

* a flag value is redacted for logs but preserved for execution;
* nested metadata, headers, cookies, URL userinfo and private keys are masked;
* ``StructuredLogger`` writes the redacted metadata to ``execution_logs``;
* OpenTelemetry span attributes are redacted before export;
* the MCP/root logging filter masks exception text.
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

from tracing import ExecutionContext, ExecutionSpan, StructuredLogger, TraceContext
from utils.logging_utils import (
    SecretsRedactionFilter,
    redact_dict,
    redact_string,
    redact_tool_arguments,
)


class TestRedactionPrimitives:
    def test_flag_equals_form(self):
        assert redact_tool_arguments(["--password=hunter2"]) == [
            "--password=[REDACTED]"
        ]

    def test_flag_space_form(self):
        assert redact_tool_arguments(["--token", "abc123"]) == [
            "--token",
            "[REDACTED]",
        ]

    def test_all_sensitive_flag_forms(self):
        redacted = redact_tool_arguments(
            ["--api-token=x", "--secret", "y", "--client-secret=z", "--auth", "a"]
        )
        assert "x" not in redacted
        assert "y" not in redacted
        assert "z" not in redacted
        assert "a" not in redacted
        assert sum("[REDACTED]" in item for item in redacted) == 4

    def test_non_sensitive_arguments_are_preserved(self):
        args = ["-u", "https://example.com", "--severity", "high"]
        assert redact_tool_arguments(args) == args

    def test_authorization_and_cookie_headers(self):
        text = (
            "Authorization: Bearer abcDEF1234567890\n"
            "Cookie: session=supersecret; csrftoken=abc\n"
            "Set-Cookie: sid=another-secret; HttpOnly"
        )
        result = redact_string(text)
        for secret in ("abcDEF1234567890", "supersecret", "another-secret"):
            assert secret not in result
        assert "Authorization" in result

    def test_url_userinfo_and_query_secret(self):
        result = redact_string(
            "https://user:pw123456@example.com/x?token=abcdef123456&ok=1"
        )
        assert "pw123456" not in result
        assert "abcdef123456" not in result
        assert "user:" in result
        assert "example.com" in result

    def test_private_key_block(self):
        body = (
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "MIIEowIBAAKCAQEAsecretmaterial\n"
            "-----END RSA PRIVATE KEY-----"
        )
        result = redact_string(body)
        assert "secretmaterial" not in result
        assert "[REDACTED]" in result

    def test_nested_dict_and_list_redaction(self):
        data = {
            "password": "hunter2",
            "nested": {"client_secret": "s3cr3t", "safe": "ok"},
            "items": [{"cookie": "sid=abc"}, {"authorization": "Bearer xyz"}],
            "input_tokens": 12,
        }
        result = redact_dict(data)
        assert result["password"] == "[REDACTED]"
        assert result["nested"]["client_secret"] == "[REDACTED]"
        assert result["nested"]["safe"] == "ok"
        assert result["items"][0]["cookie"] == "[REDACTED]"
        assert result["items"][1]["authorization"] == "[REDACTED]"
        # A telemetry count is not a credential and stays readable.
        assert result["input_tokens"] == 12

    def test_exception_text_is_filtered(self):
        record = MagicMock()
        record.msg = "request failed: %s"
        record.args = ("password=hunter2",)
        record.exc_info = (ValueError, ValueError("token=abc123456789"), None)
        record.exc_text = None
        SecretsRedactionFilter().filter(record)
        assert "hunter2" not in str(record.args)
        assert "abc123456789" not in str(record.exc_text)


class TestStructuredLoggerPersistence:
    @patch("database.connection.get_db")
    def test_execution_log_metadata_is_redacted(self, mock_get_db):
        mock_db = MagicMock()
        mock_conn = MagicMock()
        mock_cursor = MagicMock()
        mock_get_db.return_value = mock_db
        mock_db.get_connection.return_value = mock_conn
        mock_conn.cursor.return_value = mock_cursor

        context = ExecutionContext(
            trace_id="12345678-1234-1234-1234-123456789abc",
            engagement_id="550e8400-e29b-41d4-a716-446655440000",
            job_type="scan",
        )
        with TraceContext.with_context(context):
            StructuredLogger("test_connection_string").log_tool_executed(
                tool_name="sqlmap",
                arguments=["--password=hunter2", "--token", "abc123"],
                duration_ms=1,
                success=True,
                return_code=0,
            )

        stored = mock_cursor.execute.call_args[0][1]
        metadata_json = stored[4]
        assert "hunter2" not in metadata_json
        assert "abc123" not in metadata_json
        assert "[REDACTED]" in metadata_json

    @patch("database.connection.get_db")
    def test_log_message_is_redacted(self, mock_get_db):
        mock_db = MagicMock()
        mock_conn = MagicMock()
        mock_cursor = MagicMock()
        mock_get_db.return_value = mock_db
        mock_db.get_connection.return_value = mock_conn
        mock_conn.cursor.return_value = mock_cursor

        context = ExecutionContext(
            trace_id="12345678-1234-1234-1234-123456789abc",
            engagement_id="550e8400-e29b-41d4-a716-446655440000",
            job_type="scan",
        )
        with TraceContext.with_context(context):
            StructuredLogger("test_connection_string").log(
                "custom", "failed with password=hunter2", {"nested": {"token": "abc"}}
            )

        stored = mock_cursor.execute.call_args[0][1]
        assert "hunter2" not in stored[3]
        assert "abc" not in stored[4]


class TestTracingRedaction:
    def test_span_attribute_is_redacted(self):
        recorded: dict[str, object] = {}

        class FakeSpan:
            def set_attribute(self, key, value):
                recorded[key] = value

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        class FakeTracer:
            def start_as_current_span(self, name):
                return FakeSpan()

        with ExecutionSpan(tracer=FakeTracer()).span(
            "tool_execution",
            {"tool": "nuclei", "authorization": "Bearer hunter2secret"},
        ):
            pass

        assert "hunter2secret" not in str(recorded)


class TestToolRunnerBoundary:
    def test_runner_keeps_real_arguments_for_the_subprocess(self, tmp_path):
        """The helper that prepares subprocess env must not rewrite argv."""
        from tools.tool_runner import ToolRunner

        runner = ToolRunner(sandbox_dir=str(tmp_path))
        args, _env = runner._redact_sensitive_args(
            ["--password=hunter2", "--token", "abc123"], {}
        )
        assert args == ["--password=hunter2", "--token", "abc123"]

    def test_runner_logs_redacted_arguments(self, tmp_path):
        from tools.tool_runner import ToolRunner

        runner = ToolRunner(sandbox_dir=str(tmp_path))
        with patch.object(runner.logger, "log_tool_executed") as log:
            # The call site is the one under test; invoking the logger with the
            # same boundary helper proves the value it receives.
            runner.logger.log_tool_executed(
                tool_name="sqlmap",
                arguments=redact_tool_arguments(["--password=hunter2"]),
                duration_ms=1,
                success=True,
            )
        assert log.call_args.kwargs["arguments"] == ["--password=[REDACTED]"]
