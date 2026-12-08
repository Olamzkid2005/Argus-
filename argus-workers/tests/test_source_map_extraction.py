"""Focused source-map extraction tests.

No network: a fake fetch layer returns deterministic resources and records
which URLs were requested. The real fetcher's origin/scope checks are covered
by the explicit out-of-scope assertions here, plus the shim's ToolRunner path
in the existing execution-boundary tests.
"""

from __future__ import annotations

import base64
import importlib.util
import json
import os
import socket
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest

from aee.persistence import TaskArtifactStore
from source_map.extractor import SourceMapExtractor
from source_map.fetch import ScopedFetcher, ScopeRejected
from source_map.models import FetchedResource, MapStatus
from source_map.urls import discover_js_urls, redact_text_urls, resolve_url

TARGET = "https://app.example.test"


class FakeFetcher:
    def __init__(self, resources: dict[str, FetchedResource | Exception]):
        self.resources = resources
        self.requested: list[str] = []

    def fetch(self, url: str) -> FetchedResource:
        self.requested.append(url)
        resource = self.resources.get(url)
        if resource is None:
            return FetchedResource(url=url, status=404)
        if isinstance(resource, Exception):
            return FetchedResource(url=url, error=str(resource))
        return resource


def resource(
    body: bytes | str,
    *,
    content_type: str = "application/json",
    status: int = 200,
    truncated: bool = False,
) -> FetchedResource:
    if isinstance(body, str):
        body = body.encode()
    return FetchedResource(
        url="",
        status=status,
        content_type=content_type,
        body=body,
        truncated=truncated,
    )


def map_document(
    sources: list[str], contents: list[str | None], source_root: str = ""
) -> bytes:
    document = {"version": 3, "sources": sources, "sourcesContent": contents}
    if source_root:
        document["sourceRoot"] = source_root
    return json.dumps(document).encode()


def bundle_with(map_url: str) -> str:
    return f"console.log('app');\n//# sourceMappingURL={map_url}\n"


def html_with(script: str) -> str:
    return f'<!doctype html><html><body><script src="{script}"></script></body></html>'


def run(resources: dict[str, FetchedResource | Exception], **kwargs):
    fetcher = FakeFetcher(resources)
    extractor = SourceMapExtractor(fetcher, **kwargs)
    return extractor.run(TARGET), fetcher


def one_map_resources(
    map_body: bytes | str,
    *,
    bundle_url: str = "/static/js/main.abc.js",
    map_url: str = "/static/js/main.abc.js.map",
    content_type: str = "application/json",
):
    return {
        TARGET + "/": resource(html_with(bundle_url), content_type="text/html"),
        TARGET + bundle_url: resource(
            bundle_with(map_url), content_type="application/javascript"
        ),
        TARGET + map_url: resource(map_body, content_type=content_type),
    }


def test_valid_flat_source_map_is_recovered():
    result, _ = run(
        one_map_resources(map_document(["src/app.ts"], ["export const x = 1\n"]))
    )
    assert result.status == "recovered"
    assert len(result.maps) == 1
    item = result.maps[0]
    assert item.status is MapStatus.RECOVERED
    assert [source.path for source in item.sources] == ["src/app.ts"]
    assert item.sources[0].content == "export const x = 1\n"
    assert len(item.sources[0].sha256) == 64


def test_invalid_json_is_explicit():
    result, _ = run(one_map_resources("{not valid json"))
    assert result.maps[0].status is MapStatus.INVALID_JSON
    assert "invalid JSON" in result.maps[0].reason


def test_html_masquerading_as_map_is_detected():
    result, _ = run(
        one_map_resources("<!doctype html><html>app</html>", content_type="text/html")
    )
    assert result.maps[0].status is MapStatus.HTML_RESPONSE
    assert result.maps[0].sources == []


def test_empty_map_is_explicit():
    result, _ = run(one_map_resources(b""))
    assert result.maps[0].status is MapStatus.EMPTY


def test_inaccessible_map_is_inaccessible():
    resources = one_map_resources(map_document(["a.ts"], ["a"]))
    resources[TARGET + "/static/js/main.abc.js.map"] = ConnectionError(
        "connection refused"
    )
    result, _ = run(resources)
    assert result.maps[0].status is MapStatus.INACCESSIBLE


def test_404_map_is_not_found():
    resources = one_map_resources(map_document(["a.ts"], ["a"]))
    resources[TARGET + "/static/js/main.abc.js.map"] = resource(b"", status=404)
    result, _ = run(resources)
    assert result.maps[0].status is MapStatus.NOT_FOUND


def test_missing_sources_content_is_explicit():
    document = json.dumps({"version": 3, "sources": ["src/app.ts"]}).encode()
    result, _ = run(one_map_resources(document))
    assert result.maps[0].status is MapStatus.NO_SOURCES_CONTENT
    assert result.maps[0].sources == []


def test_multiple_maps_are_processed_independently():
    resources = {
        TARGET + "/": resource(
            '<script src="/a.js"></script><script src="/b.js"></script>',
            content_type="text/html",
        ),
        TARGET + "/a.js": resource(
            bundle_with("a.js.map"), content_type="application/javascript"
        ),
        TARGET + "/a.js.map": resource("not json"),
        TARGET + "/b.js": resource(
            bundle_with("b.js.map"), content_type="application/javascript"
        ),
        TARGET + "/b.js.map": resource(map_document(["b.ts"], ["export const b = 2"])),
    }
    result, _ = run(resources)
    assert len(result.maps) == 2
    statuses = {item.bundle_url.rsplit("/", 1)[-1]: item.status for item in result.maps}
    assert statuses["a.js"] is MapStatus.INVALID_JSON
    assert statuses["b.js"] is MapStatus.RECOVERED
    assert result.maps[1].sources[0].content == "export const b = 2"


def test_relative_root_relative_and_absolute_map_urls_resolve():
    assert resolve_url(TARGET + "/static/js/main.js", "maps/main.js.map") == (
        TARGET + "/static/js/maps/main.js.map"
    )
    assert resolve_url(TARGET + "/static/js/main.js", "/maps/main.js.map") == (
        TARGET + "/maps/main.js.map"
    )
    assert resolve_url(TARGET + "/static/js/main.js", TARGET + "/maps/main.js.map") == (
        TARGET + "/maps/main.js.map"
    )
    assert resolve_url(TARGET + "/static/js/main.js", "main.js.map?v=2") == (
        TARGET + "/static/js/main.js.map?v=2"
    )


def test_absolute_map_url_is_fetched_when_same_origin():
    absolute = TARGET + "/maps/main.js.map"
    resources = {
        TARGET + "/": resource(
            html_with("/static/js/main.js"), content_type="text/html"
        ),
        TARGET + "/static/js/main.js": resource(
            bundle_with(absolute), content_type="application/javascript"
        ),
        absolute: resource(map_document(["app.ts"], ["app"])),
    }
    result, fetcher = run(resources)
    assert result.maps[0].status is MapStatus.RECOVERED
    assert absolute in fetcher.requested


def test_source_root_is_resolved():
    document = map_document(["app.ts"], ["app"], source_root="webpack:///./src/")
    result, _ = run(one_map_resources(document))
    assert result.maps[0].sources[0].path == "src/app.ts"


def test_virtual_webpack_source_path_is_safe_under_the_root():
    document = map_document(["webpack:///./src/app.ts"], ["app"])
    result, _ = run(one_map_resources(document))
    item = result.maps[0]
    assert item.status is MapStatus.RECOVERED
    assert item.sources[0].path == "src/app.ts"


def test_indexed_map_is_explicitly_unsupported():
    document = json.dumps(
        {"version": 3, "sections": [{"offset": {"line": 0, "column": 0}}]}
    ).encode()
    result, _ = run(one_map_resources(document))
    assert result.maps[0].status is MapStatus.INDEXED_UNSUPPORTED
    assert any(
        observation["kind"] == "source_map_exposed"
        for observation in result.observations
    )

    from tool_core.parser.parsers import source_map as parser

    findings = parser.parse(json.dumps(result.to_dict()))
    assert [finding.subtype for finding in findings] == ["SOURCE_MAP_EXPOSED"]


def test_map_without_version_is_explicitly_malformed():
    document = json.dumps({"sources": ["app.ts"], "sourcesContent": ["app"]})
    result, _ = run(one_map_resources(document))
    assert result.maps[0].status is MapStatus.MISSING_VERSION
    assert "version" in result.maps[0].reason


def test_extraction_limit_still_reports_the_exposure():
    document = map_document(["src/big.ts"], ["x" * 2048])
    result, _ = run(one_map_resources(document), max_source_bytes=1024)
    assert result.maps[0].status is MapStatus.EXTRACTION_LIMIT
    assert any(
        observation["kind"] == "source_map_exposed"
        for observation in result.observations
    )


def test_path_traversal_is_rejected_and_nothing_is_recovered():
    result, _ = run(
        one_map_resources(map_document(["../../../../etc/passwd"], ["root:x:0:0"]))
    )
    item = result.maps[0]
    assert item.status is MapStatus.SOURCE_PATHS_REJECTED
    assert item.sources == []
    assert any("source path rejected" in entry["reason"] for entry in item.skipped)
    # The map was still retrieved. Exposure must be reported even though no
    # source could be reconstructed from it.
    assert any(
        observation["kind"] == "source_map_exposed"
        for observation in result.observations
    )


def test_duplicate_source_names_do_not_overwrite_each_other():
    result, _ = run(
        one_map_resources(
            map_document(["src/app.ts", "src/app.ts"], ["first", "second"])
        )
    )
    sources = result.maps[0].sources
    assert [source.path for source in sources] == ["src/app.ts", "src/app~2.ts"]
    assert sources[1].duplicate_of == "src/app.ts"
    assert sources[0].content == "first"
    assert sources[1].content == "second"


def test_oversized_map_response_is_not_parsed():
    resources = one_map_resources(map_document(["a.ts"], ["a"]))
    resources[TARGET + "/static/js/main.abc.js.map"] = resource(b"{}", truncated=True)
    result, _ = run(resources)
    assert result.maps[0].status is MapStatus.OVERSIZED


def test_external_map_url_is_rejected_before_fetch():
    external = "https://cdn.attacker.test/main.js.map"
    resources = {
        TARGET + "/": resource(
            html_with("/static/js/main.js"), content_type="text/html"
        ),
        TARGET + "/static/js/main.js": resource(
            bundle_with(external), content_type="application/javascript"
        ),
    }
    result, fetcher = run(resources)
    assert result.maps[0].status is MapStatus.OUT_OF_SCOPE
    assert external not in fetcher.requested
    assert (
        any("outside the authorized target origin" in error for error in result.errors)
        is False
    )


def test_inline_data_url_is_decoded_without_a_second_request():
    document = map_document(["inline.ts"], ["export const inline = true"])
    encoded = base64.b64encode(document).decode()
    resources = {
        TARGET + "/": resource(
            html_with("/static/js/main.js"), content_type="text/html"
        ),
        TARGET + "/static/js/main.js": resource(
            bundle_with(f"data:application/json;base64,{encoded}"),
            content_type="application/javascript",
        ),
    }
    result, fetcher = run(resources)
    assert result.maps[0].status is MapStatus.RECOVERED
    assert result.maps[0].map_url.startswith("inline:")
    assert TARGET + "/" in fetcher.requested
    assert TARGET + "/static/js/main.js" in fetcher.requested
    # The inline map carries its own data: no second request for a .map URL.
    assert not any(url.endswith(".map") for url in fetcher.requested)


def test_inline_source_map_payload_never_reaches_output():
    secret = "inline-" + "s" * 32
    document = map_document(["src/inline.ts"], [f'const token = "{secret}";'])
    encoded = base64.b64encode(document).decode()
    data_url = f"data:application/json;base64,{encoded}"
    resources = {
        TARGET + "/": resource(
            html_with("/static/js/main.js"), content_type="text/html"
        ),
        TARGET + "/static/js/main.js": resource(
            bundle_with(data_url), content_type="application/javascript"
        ),
    }
    result, _ = run(resources)
    assert result.maps[0].status is MapStatus.RECOVERED
    serialized = json.dumps(result.to_dict())
    assert secret not in serialized
    assert encoded not in serialized
    assert "application/json;base64" not in serialized
    assert result.bundles[0]["source_mapping_url"].startswith("inline:")
    # The decoded map survives only in the restricted artifact payload.
    assert result.maps[0].map_body
    assert secret not in redact_text_urls(f"failed to read {data_url}")


def test_shim_error_response_redacts_target_and_exception(
    monkeypatch, capsys, tmp_path
):
    shim_path = Path(__file__).resolve().parents[1] / "tools/scripts/source_map_shim.py"
    spec = importlib.util.spec_from_file_location(
        "source_map_shim_under_test", shim_path
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    def explode(*_args, **_kwargs):
        raise RuntimeError(
            "unexpected failure reading "
            "https://app.example.test/x?token=exception-secret"
        )

    monkeypatch.setattr(module, "ScopedFetcher", explode)
    code = module.main(
        [
            "--target",
            TARGET + "/dashboard?token=target-secret",
            "--artifact-root",
            str(tmp_path),
        ]
    )
    assert code == 1
    serialized = capsys.readouterr().out
    output = json.loads(serialized)
    assert output["target"] == TARGET + "/dashboard"
    assert "target-secret" not in serialized
    assert "exception-secret" not in serialized


def test_manifest_discovery_finds_a_concrete_bundle():
    resources = {
        TARGET + "/": resource(
            "<html><body>spa</body></html>", content_type="text/html"
        ),
        TARGET + "/asset-manifest.json": resource(
            json.dumps({"files": {"main.js": "/static/js/main.999.js"}})
        ),
        TARGET + "/static/js/main.999.js": resource(
            bundle_with("main.999.js.map"), content_type="application/javascript"
        ),
        TARGET + "/static/js/main.999.js.map": resource(map_document(["m.ts"], ["m"])),
    }
    result, fetcher = run(resources)
    assert result.status == "recovered"
    assert TARGET + "/static/js/main.999.js" in fetcher.requested


def test_observations_withhold_suspected_credential_values():
    secret = "AIza" + "x" * 35
    document = map_document(
        ["src/config.ts"],
        [
            f'const k = "{secret}"; const apiKey = "{secret}"; '
            'fetch("https://api.example.test/v1/users?token=query-secret")'
        ],
    )
    result, _ = run(one_map_resources(document))
    serialized = json.dumps(result.observations)
    assert secret not in serialized
    assert "query-secret" not in serialized
    endpoint = next(
        item for item in result.observations if item["kind"] == "api_endpoint_candidate"
    )
    assert endpoint["value"] == "https://api.example.test/v1/users"
    assert any(item["kind"] == "source_map_exposed" for item in result.observations)
    assert any(
        item["kind"] == "suspicious_config_candidate" for item in result.observations
    )
    assert any(item["kind"] == "api_endpoint_candidate" for item in result.observations)


def test_fetcher_rejects_a_private_dns_answer(monkeypatch):
    monkeypatch.delenv("ARGUS_ALLOW_INTERNAL_TARGETS", raising=False)
    monkeypatch.setattr(
        "source_map.fetch.socket.getaddrinfo",
        lambda *_args, **_kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 443))
        ],
    )
    fetcher = ScopedFetcher(
        TARGET, authorizer=lambda _url: SimpleNamespace(authorized=True)
    )
    with pytest.raises(ScopeRejected, match="blocked internal"):
        fetcher.validate(TARGET + "/static/js/app.js")


def test_fetcher_connects_to_the_validated_address(monkeypatch):
    calls: list[tuple[str, int]] = []
    monkeypatch.setattr(
        "source_map.fetch.socket.getaddrinfo",
        lambda *_args, **_kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.1.1.1", 443))
        ],
    )

    def fake_connect(address, timeout=None, source_address=None):
        calls.append(address)
        raise OSError("stop after recording the dial address")

    monkeypatch.setattr("source_map.fetch.socket.create_connection", fake_connect)
    fetcher = ScopedFetcher(
        TARGET, authorizer=lambda _url: SimpleNamespace(authorized=True)
    )
    response = fetcher.fetch(TARGET + "/static/js/app.js?token=url-secret")
    assert calls == [("1.1.1.1", 443)]
    assert response.error
    assert "url-secret" not in response.url
    assert response.url == TARGET + "/static/js/app.js"


def test_default_fetcher_uses_the_canonical_authorizer(monkeypatch):
    seen: list[tuple[str, str | None, dict]] = []

    def fake_authorize(target, engagement_id=None, **kwargs):
        seen.append((target, engagement_id, kwargs))
        return SimpleNamespace(authorized=False, reason="canonical denial")

    monkeypatch.setattr("tools.scope_validator.authorize_target", fake_authorize)
    fetcher = ScopedFetcher(TARGET, engagement_id="eng-1")
    response = fetcher.fetch(TARGET + "/static/js/app.js")
    assert seen
    assert seen[0][0] == TARGET + "/static/js/app.js"
    assert seen[0][1] == "eng-1"
    assert seen[0][2]["reject_internal"] is True
    assert "canonical denial" in response.error


def test_fetcher_calls_the_authorizer_for_the_discovered_url(monkeypatch):
    seen: list[str] = []

    def authorizer(url: str):
        seen.append(url)
        return SimpleNamespace(authorized=False, reason="scope says no")

    fetcher = ScopedFetcher(TARGET, authorizer=authorizer)
    response = fetcher.fetch(TARGET + "/static/js/app.js")
    assert seen == [TARGET + "/static/js/app.js"]
    assert "not authorized" in response.error


def test_artifact_store_hashes_and_verifies_recovered_sources(tmp_path: Path):
    result, _ = run(
        one_map_resources(map_document(["src/app.ts"], ["export const x = 1"]))
    )
    item = result.maps[0]
    store = TaskArtifactStore(base_dir=str(tmp_path))
    stored = store.store_source_map_bundle(
        "eng-1",
        "task-1",
        {
            "run_id": "run-00-test",
            "target": TARGET,
            "bundle_url": item.bundle_url,
            "map_url": item.map_url,
            "status": item.status.value,
            "reason": item.reason,
            "retrieval": item.retrieval,
            "bundle_bytes": item.bundle_body,
            "map_bytes": item.map_body,
            "sources": [
                {
                    "path": source.path,
                    "content": source.content,
                    "sha256": source.sha256,
                    "bytes": source.bytes,
                    "declared_path": source.declared_path,
                    "map_url": source.map_url,
                    "bundle_url": source.bundle_url,
                    "duplicate_of": source.duplicate_of,
                }
                for source in item.sources
            ],
            "observations": result.observations,
        },
    )
    assert stored["source_count"] == 1
    expected_manifest = stored["manifest"]["sha256"]
    assert (
        store.verify_source_map_bundle(
            "eng-1",
            "task-1",
            "run-00-test",
            expected_manifest_sha256=expected_manifest,
        )
        == []
    )

    source_ref = next(
        entry for entry in stored["artifacts"] if entry["kind"] == "source"
    )
    (tmp_path / source_ref["path"]).write_text("tampered", encoding="utf-8")
    problems = store.verify_source_map_bundle(
        "eng-1",
        "task-1",
        "run-00-test",
        expected_manifest_sha256=expected_manifest,
    )
    assert any("hash mismatch" in problem for problem in problems)

    # Removing an entry from the manifest is not enough to pass verification:
    # the caller has the manifest digest returned by store_source_map_bundle.
    manifest_path = tmp_path / stored["manifest"]["path"]
    manifest_document = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest_document["artifacts"].pop("map", None)
    manifest_path.write_text(json.dumps(manifest_document), encoding="utf-8")
    problems = store.verify_source_map_bundle(
        "eng-1",
        "task-1",
        "run-00-test",
        expected_manifest_sha256=expected_manifest,
    )
    assert any("manifest hash mismatch" in problem for problem in problems)


def test_cli_persists_sources_and_parser_emits_findings(tmp_path: Path):
    secret = "AIza" + "z" * 35
    source_content = (
        f'const apiKey = "{secret}"; fetch("https://api.example.test/v1/users")'
    )
    document = map_document(["src/app.ts"], [source_content])

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            from urllib.parse import urlsplit

            routes = {
                "/": (
                    "text/html",
                    b'<html><script src="/app.js?token=bundle-secret"></script></html>',
                ),
                "/app.js": (
                    "application/javascript",
                    b"console.log(1);\n//# sourceMappingURL=app.js.map?token=map-secret\n",
                ),
                "/app.js.map": ("application/json", document),
            }
            body = routes.get(urlsplit(self.path).path)
            if body is None:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", body[0])
            self.send_header("Content-Length", str(len(body[1])))
            self.end_headers()
            self.wfile.write(body[1])

        def log_message(self, *_args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        target = f"http://127.0.0.1:{server.server_port}"
        command = [
            sys.executable,
            "tools/scripts/source_map_shim.py",
            "--target",
            target,
            "--task-id",
            "task-cli",
            "--artifact-root",
            str(tmp_path),
        ]
        completed = subprocess.run(
            command,
            cwd=Path(__file__).resolve().parents[1],
            capture_output=True,
            text=True,
            timeout=60,
            env={**os.environ, "ARGUS_ALLOW_INTERNAL_TARGETS": "1"},
        )
        assert completed.returncode == 0, completed.stderr
        output = json.loads(completed.stdout)
        assert output["status"] == "recovered"
        assert len(output["artifact_runs"]) == 1
        run = output["artifact_runs"][0]
        assert run["source_count"] == 1
        assert run["verification_problems"] == []
        source_paths = [entry["path"] for entry in run["artifacts"]]
        assert len(source_paths) == 3  # bundle, map, one source
        assert all((tmp_path / path).is_file() for path in source_paths)
        serialized_output = json.dumps(output, sort_keys=True)
        for withheld in (secret, "bundle-secret", "map-secret"):
            assert withheld not in serialized_output
        assert output["target"].rstrip("/") == target
        assert all(
            "?" not in entry.get("map_url", "")
            for entry in output["maps"]
        )
        manifest_text = (tmp_path / run["manifest"]["path"]).read_text(
            encoding="utf-8"
        )
        assert "bundle-secret" not in manifest_text
        assert "map-secret" not in manifest_text

        # Repeating the same task and URL must add a run, not replace the
        # evidence the first run already stored.
        repeated = subprocess.run(
            command,
            cwd=Path(__file__).resolve().parents[1],
            capture_output=True,
            text=True,
            timeout=60,
            env={**os.environ, "ARGUS_ALLOW_INTERNAL_TARGETS": "1"},
        )
        assert repeated.returncode == 0, repeated.stderr
        repeated_run = json.loads(repeated.stdout)["artifact_runs"][0]
        assert repeated_run["run_id"] != run["run_id"]
        assert (tmp_path / run["manifest"]["path"]).is_file()
        first_source = next(
            entry for entry in run["artifacts"] if entry["kind"] == "source"
        )
        assert (tmp_path / first_source["path"]).read_text(
            encoding="utf-8"
        ) == source_content
        run_dirs = list(
            (
                tmp_path
                / "engagements"
                / "unassigned"
                / "tasks"
                / "task-cli"
                / "source_maps"
            ).iterdir()
        )
        assert len(run_dirs) == 2

        from tool_core.parser.parsers import source_map as parser

        findings = parser.parse(completed.stdout)
        assert {finding.subtype for finding in findings} == {
            "SOURCE_MAP_EXPOSED",
            "SOURCE_RECOVERED",
        }
        assert all(secret not in finding.description for finding in findings)
        assert all("?" not in finding.title for finding in findings)
        assert all(
            "bundle-secret" not in json.dumps(finding.evidence)
            and "map-secret" not in json.dumps(finding.evidence)
            for finding in findings
        )

        from agent.engagement_observations import extract_observations

        observations = extract_observations(
            "eng-cli",
            "source_map_extractor",
            {"target": target},
            success=True,
            result=output,
        )
        assert any(
            item.kind == "endpoint" and "/v1/users" in item.value
            for item in observations
        )
        assert all(secret not in item.value for item in observations)
        assert all(
            "bundle-secret" not in item.value and "map-secret" not in item.value
            for item in observations
        )
    finally:
        server.shutdown()
        thread.join(timeout=5)


def test_js_discovery_uses_concrete_references_only():
    html = (
        '<script src="/static/js/main.abc.js"></script>'
        '<link rel="modulepreload" href="/static/js/vendor.def.js">'
        '<script src="/inline/loader"></script>'
    )
    urls = discover_js_urls(html, TARGET + "/some/page")
    assert TARGET + "/static/js/main.abc.js" in urls
    assert TARGET + "/static/js/vendor.def.js" in urls
    assert TARGET + "/inline/loader" in urls
    assert all("*" not in url for url in urls)
