"""Upload and path-traversal verification (W4.2).

Values are judged against a safe control upload and read-back. A rejected
upload is not a finding; serving uploaded script/HTML with a response artifact
proves the risk. Upload checks run on lab targets only unless explicitly
approved.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urljoin, urlsplit

from security_verification.common import (
    Verdict,
    evidence_digest,
    request,
    response_snapshot,
)

MARKER = "ARGUS_UPLOAD_PWN_5f3c"
ACTIVE_TYPES = ("text/html", "application/x-httpd-php", "application/x-php", "text/x-php")


def _is_lab_target(target: str) -> bool:
    host = (urlsplit(target).hostname or "").lower()
    if host in {"localhost", "127.0.0.1", "::1"}:
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_private or ip.is_loopback
    except ValueError:
        return False


def _parse_upload_forms(html: str, page_url: str, base: str) -> list[dict[str, str]]:
    forms: list[dict[str, str]] = []
    for match in re.finditer(
        r"<form([^>]*)>(.*?)</form>", html or "", re.IGNORECASE | re.DOTALL
    ):
        attrs, body = match.group(1), match.group(2)
        action_match = re.search(r'action=["\']([^"\']*)["\']', attrs, re.IGNORECASE)
        action = action_match.group(1) if action_match else page_url or "/"
        if "multipart/form-data" not in attrs.lower() and 'type="file"' not in body.lower():
            continue
        field = re.search(
            r'<input[^>]*type=["\']file["\'][^>]*name=["\']([^"\']+)["\']',
            body,
            re.IGNORECASE,
        )
        if not field:
            field = re.search(
                r'<input[^>]*name=["\']([^"\']+)["\'][^>]*type=["\']file["\']',
                body,
                re.IGNORECASE,
            )
        if field:
            forms.append(
                {
                    "action": urljoin(base + "/", action.lstrip("/")),
                    "field": field.group(1),
                    "source": "html-form",
                }
            )
    return forms


def discover_upload_forms(
    client,
    guard,
    base: str,
    *,
    engagement_id: str = "",
    crawl: bool = True,
    max_pages: int = 3,
) -> list[dict[str, str]]:
    """Find upload forms/API endpoints from crawl, OpenAPI and the object map."""
    from security_verification.common import request as guarded_request

    forms: list[dict[str, str]] = []
    seen_actions: set[str] = set()

    def add(action: str, field: str, source: str) -> None:
        absolute = urljoin(base + "/", action.lstrip("/")) if action else base
        key = f"{absolute}|{field}|{source}"
        if key in seen_actions:
            return
        seen_actions.add(key)
        forms.append({"action": absolute, "field": field or "file", "source": source})

    pages = [base]
    discovered_links: list[str] = []
    for page_index, page in enumerate(pages):
        if page_index >= max(1, max_pages):
            break
        try:
            resp = guarded_request(guard, "GET", page, session=client, timeout=8)
        except Exception:  # noqa: BLE001
            continue
        if resp.status_code != 200:
            continue
        html = resp.text or ""
        for form in _parse_upload_forms(html, page, base):
            add(form["action"], form["field"], "html-form")
        if crawl:
            for href in re.findall(r'href=["\']([^"\']+)["\']', html, re.IGNORECASE):
                absolute = urljoin(page, href)
                if absolute.startswith(base) and absolute not in pages and absolute not in discovered_links:
                    discovered_links.append(absolute)
        for new_page in discovered_links:
            if new_page not in pages and len(pages) < max_pages:
                pages.append(new_page)

    # OpenAPI documents can describe multipart upload endpoints directly.
    for spec_path in ("/openapi.json", "/swagger.json", "/api/openapi.json", "/api-docs"):
        try:
            spec_resp = guarded_request(
                guard, "GET", base + spec_path, session=client, timeout=6
            )
        except Exception:  # noqa: BLE001
            continue
        if spec_resp.status_code != 200:
            continue
        try:
            spec = spec_resp.json()
        except Exception:  # noqa: BLE001
            continue
        paths = spec.get("paths") if isinstance(spec, dict) else None
        if not isinstance(paths, dict):
            continue
        for route, methods in paths.items():
            if not isinstance(route, str) or not isinstance(methods, dict):
                continue
            for method, operation in methods.items():
                if str(method).lower() not in {"post", "put", "patch"} or not isinstance(operation, dict):
                    continue
                body = ((operation.get("requestBody") or {}).get("content") or {})
                multipart = body.get("multipart/form-data") if isinstance(body, dict) else None
                if not multipart:
                    continue
                properties = (((multipart or {}).get("schema") or {}).get("properties") or {})
                field = "file"
                for name, schema in properties.items():
                    if isinstance(schema, dict) and (
                        schema.get("format") == "binary" or schema.get("type") == "string"
                    ):
                        field = str(name)
                        break
                add(route, field, f"openapi:{spec_path}")

    # Engagement-owned object map entries can name upload/import surfaces.
    if engagement_id:
        try:
            from security_verification.object_map import load_object_map

            object_map = load_object_map(engagement_id)
        except Exception:  # noqa: BLE001
            object_map = None
        if object_map is not None:
            for item in object_map.objects:
                lowered = f"{item.object_type} {item.endpoint}".lower()
                if any(token in lowered for token in ("upload", "file", "import", "image", "attachment")):
                    add(item.endpoint, "file", "object-map")
    return forms


def discover_traversal_candidates(
    client,
    guard,
    base: str,
    *,
    page_url: str = "",
    max_candidates: int = 5,
) -> list[dict[str, str]]:
    """Find discovered file/path parameters that can feed the LFI oracle."""
    from security_verification.common import request as guarded_request

    pages = [page_url or base]
    candidates: list[dict[str, str]] = []
    seen: set[str] = set()
    for page in pages:
        try:
            resp = guarded_request(guard, "GET", page, session=client, timeout=8)
        except Exception:  # noqa: BLE001
            continue
        if resp.status_code != 200:
            continue
        html = resp.text or ""
        urls = re.findall(r'(?:href|src|action)=["\']([^"\']+)["\']', html, re.IGNORECASE)
        for raw in urls:
            absolute = urljoin(page, raw)
            parts = urlsplit(absolute)
            if not parts.query:
                continue
            for pair in parts.query.split("&"):
                name = pair.split("=", 1)[0]
                if name.lower() not in {
                    "file",
                    "path",
                    "page",
                    "template",
                    "include",
                    "doc",
                    "document",
                    "download",
                    "filename",
                    "image",
                    "dir",
                    "folder",
                }:
                    continue
                if absolute in seen:
                    break
                seen.add(absolute)
                candidates.append({"url": absolute, "parameter": name})
                break
            if len(candidates) >= max_candidates:
                return candidates
    return candidates


def _upload(
    client,
    guard,
    url: str,
    field: str,
    filename: str,
    content: bytes,
    content_type: str,
    *,
    headers: dict[str, str] | None = None,
) -> Any:
    return request(
        guard,
        "POST",
        url,
        session=client,
        headers=headers or {},
        files={field: (filename, content, content_type)},
        timeout=10,
    )


def _served_url(base: str, response_json: Any, fallback: str) -> str:
    if isinstance(response_json, dict):
        for key in ("url", "served_url", "path", "file"):
            value = response_json.get(key)
            if isinstance(value, str) and value:
                return value if value.startswith("http") else urljoin(base + "/", value.lstrip("/"))
    return fallback


def _served_proves_active(client, guard, url: str, marker: str) -> tuple[bool, dict[str, Any]]:
    try:
        served = request(guard, "GET", url, session=client, timeout=8)
    except Exception as exc:  # noqa: BLE001
        return False, {"error": type(exc).__name__}
    snapshot = response_snapshot(served, max_chars=500)
    content_type = str((served.headers or {}).get("Content-Type") or (served.headers or {}).get("content-type") or "").lower()
    body = served.text or ""
    active_type = any(t in content_type for t in ACTIVE_TYPES)
    active_content = active_type and (marker in body or "<script" in body.lower() or "<?php" in body.lower())
    return (served.status_code == 200 and active_content), snapshot


def verify_upload(
    *,
    target: str,
    endpoint: str,
    guard,
    field: str = "file",
    client=None,
    approved_lab: bool = False,
    max_size_bytes: int = 128 * 1024,
    headers: dict[str, str] | None = None,
    page_url: str = "",
    lfi_endpoints: list[dict[str, str]] | None = None,
    enable_lfi_probe: bool = True,
    engagement_id: str = "",
) -> Verdict:
    """Control upload, extension mismatch, active content, traversal and size checks."""
    import requests

    if not _is_lab_target(target) and not approved_lab:
        return Verdict(
            supported=False,
            completed=True,
            blocked=True,
            reproduced=None,
            reason="upload validation runs on approved lab targets only",
            evidence={"target": target, "approved_lab": approved_lab},
        )
    session = client or requests.Session()
    base = target.rstrip("/")
    findings: list[dict[str, Any]] = []
    evidence_refs: list[str] = []
    control_refs: list[str] = []
    inconclusive = False
    cases: list[dict[str, Any]] = []

    # Control upload and read-back.
    control_marker = "ARGUS-CONTROL-ok"
    try:
        control_resp = _upload(
            session, guard, endpoint, field, "argus-control.txt",
            control_marker.encode(), "text/plain", headers=headers,
        )
    except Exception as exc:  # noqa: BLE001
        return Verdict(
            reproduced=None, completed=False, inconclusive=True,
            reason=f"control upload failed: {type(exc).__name__}", error=str(exc),
        )
    if not (200 <= control_resp.status_code < 300):
        return Verdict(
            reproduced=None,
            completed=True,
            inconclusive=True,
            reason=f"control upload was rejected ({control_resp.status_code}); cannot judge validation",
            evidence={"control": response_snapshot(control_resp, max_chars=300)},
        )
    try:
        control_json = control_resp.json()
    except Exception:  # noqa: BLE001
        control_json = None
    fallback = urljoin(base + "/", "files/argus-control.txt")
    control_url = _served_url(base, control_json, fallback)
    try:
        control_served = request(guard, "GET", control_url, session=session, timeout=8)
    except Exception:  # noqa: BLE001
        control_served = None
    if control_served is None or control_served.status_code != 200 or control_marker not in (control_served.text or ""):
        return Verdict(
            reproduced=None,
            completed=True,
            inconclusive=True,
            reason="safe control upload could not be read back",
            evidence={
                "control_upload": response_snapshot(control_resp, max_chars=300),
                "control_served": response_snapshot(control_served, max_chars=300) if control_served is not None else {},
            },
        )
    control_refs.append("control-upload")
    control_refs.append("served-readback")
    cases.append({"case": "control", "status": "ok", "served_url": control_url})

    test_cases = [
        ("extension_mismatch_php", "shell.php", f"<?php echo '{MARKER}'; ?>".encode(), "image/png"),
        ("html_extension_mismatch", "page.html", f"<html><script>{MARKER}</script></html>".encode(), "image/jpeg"),
        ("missing_extension", "noext", f"<html>{MARKER}</html>".encode(), "text/html"),
    ]
    for case_name, filename, content, mime in test_cases:
        try:
            resp = _upload(session, guard, endpoint, field, filename, content, mime, headers=headers)
        except Exception as exc:  # noqa: BLE001
            inconclusive = True
            cases.append({"case": case_name, "status": "error", "reason": type(exc).__name__})
            continue
        if resp.status_code >= 400:
            cases.append({"case": case_name, "status": "rejected", "status_code": resp.status_code})
            continue
        try:
            payload = resp.json()
        except Exception:  # noqa: BLE001
            payload = None
        served_url = _served_url(base, payload, urljoin(base + "/", f"files/{filename}"))
        active, served_snapshot = _served_proves_active(session, guard, served_url, MARKER)
        cases.append(
            {
                "case": case_name,
                "status": "served_active" if active else "accepted_not_active",
                "status_code": resp.status_code,
                "served_status": served_snapshot.get("status_code"),
                "served_content_type": served_snapshot.get("headers", {}).get("content-type", ""),
            }
        )
        if active:
            evidence = {
                "case": case_name,
                "filename": filename,
                "upload_request": {"filename": filename, "content_type": mime, "content_sha256": evidence_digest(content.decode(errors="replace"))},
                "upload_response": response_snapshot(resp, max_chars=300),
                "served_response": served_snapshot,
                "served_url": served_url,
            }
            ref = evidence_digest(evidence)
            evidence_refs.append(ref)
            findings.append(
                {
                    "type": "UNRESTRICTED_FILE_UPLOAD",
                    "title": f"Uploaded {filename} was stored and served as active content",
                    "severity": "HIGH",
                    "endpoint": endpoint,
                    "confidence": 0.9,
                    "evidence": evidence,
                    "evidence_ref": ref,
                }
            )

    # Traversal filename.
    try:
        trav_resp = _upload(
            session, guard, endpoint, field, "../argus-traversal.txt",
            b"ARGUS_TRAVERSAL_MARKER", "text/plain", headers=headers,
        )
    except Exception:  # noqa: BLE001
        inconclusive = True
        trav_resp = None
    if trav_resp is not None:
        try:
            trav_json = trav_resp.json()
        except Exception:  # noqa: BLE001
            trav_json = None
        stored_as = str((trav_json or {}).get("stored_as", "")) if isinstance(trav_json, dict) else ""
        url_value = str((trav_json or {}).get("url", "")) if isinstance(trav_json, dict) else ""
        if trav_resp.status_code < 400 and (".." in stored_as or ".." in url_value):
            evidence = {
                "case": "filename_path_traversal",
                "stored_as": stored_as,
                "upload_response": response_snapshot(trav_resp, max_chars=300),
                "lfi_contract": "lfi-path-traversal-differential",
            }
            ref = evidence_digest(evidence)
            evidence_refs.append(ref)
            cases.append({"case": "filename_traversal", "status": "traversal_accepted"})
            findings.append(
                {
                    "type": "PATH_TRAVERSAL",
                    "title": "Upload filename traversal wrote outside the upload directory",
                    "severity": "HIGH",
                    "endpoint": endpoint,
                    "confidence": 0.9,
                    "evidence": evidence,
                    "evidence_ref": ref,
                }
            )
        elif trav_resp.status_code >= 400:
            cases.append({"case": "filename_traversal", "status": "rejected", "status_code": trav_resp.status_code})
        else:
            cases.append({"case": "filename_traversal", "status": "accepted_no_escape_evidence"})

    # Bounded size test.
    oversized = b"A" * (max_size_bytes + 1)
    try:
        size_resp = _upload(session, guard, endpoint, field, "argus-large.txt", oversized, "text/plain", headers=headers)
    except Exception:  # noqa: BLE001
        inconclusive = True
        size_resp = None
    if size_resp is not None:
        if size_resp.status_code < 400:
            evidence = {
                "case": "oversized_upload",
                "bytes": len(oversized),
                "upload_response": response_snapshot(size_resp, max_chars=200),
            }
            ref = evidence_digest(evidence)
            evidence_refs.append(ref)
            cases.append({"case": "size_limit", "status": "accepted_oversized"})
            findings.append(
                {
                    "type": "UPLOAD_SIZE_LIMIT_MISSING",
                    "title": "Bounded oversized upload was accepted",
                    "severity": "MEDIUM",
                    "endpoint": endpoint,
                    "confidence": 0.8,
                    "evidence": evidence,
                    "evidence_ref": ref,
                }
            )
        else:
            cases.append({"case": "size_limit", "status": "rejected", "status_code": size_resp.status_code})

    # Feed discovered path/file parameters into the existing LFI contract oracle.
    if enable_lfi_probe:
        candidates = list(lfi_endpoints or [])
        if not candidates:
            candidates = discover_traversal_candidates(
                session, guard, base, page_url=page_url or base
            )
        for candidate in candidates[:3]:
            url = candidate.get("url") or ""
            if not url:
                continue
            try:
                from tools.verification.reproduction_engine import ReproductionEngine

                engine = ReproductionEngine(allow_internal=True)
                outcome = engine.reproduce(
                    {
                        "type": "LFI",
                        "endpoint": url,
                        "parameter": candidate.get("parameter") or "file",
                    },
                    base,
                    engagement_id=engagement_id,
                    allowed_targets=[base],
                )
            except Exception as exc:  # noqa: BLE001
                inconclusive = True
                cases.append(
                    {
                        "case": "discovered_lfi",
                        "url": url,
                        "status": "error",
                        "reason": type(exc).__name__,
                    }
                )
                continue
            lfi_proved = bool(outcome.get("reproduced"))
            cases.append(
                {
                    "case": "discovered_lfi",
                    "url": url,
                    "parameter": candidate.get("parameter"),
                    "status": "reproduced" if lfi_proved else outcome.get("proof_status", "not_reproduced"),
                    "contract_id": outcome.get("contract_id"),
                }
            )
            if lfi_proved:
                evidence = {
                    "case": "discovered_lfi",
                    "url": url,
                    "parameter": candidate.get("parameter"),
                    "lfi_contract": outcome.get("contract_id"),
                    "outcome": outcome,
                }
                ref = evidence_digest(evidence)
                evidence_refs.append(ref)
                findings.append(
                    {
                        "type": "PATH_TRAVERSAL",
                        "title": "Discovered parameter allowed file traversal read",
                        "severity": "HIGH",
                        "endpoint": url,
                        "confidence": 0.9,
                        "evidence": evidence,
                        "evidence_ref": ref,
                    }
                )
                control_refs.append("lfi-benign-control")

    evidence = {"cases": cases, "lab_target": True}
    if findings:
        return Verdict(
            reproduced=True,
            completed=True,
            reason=findings[0]["title"],
            evidence=evidence,
            evidence_refs=evidence_refs,
            control_refs=sorted(set(control_refs)),
            findings=findings,
        )
    if inconclusive:
        return Verdict(
            reproduced=None,
            completed=True,
            inconclusive=True,
            reason="upload check was inconclusive; a probe failed",
            evidence=evidence,
            control_refs=sorted(set(control_refs)),
        )
    return Verdict(
        reproduced=False,
        completed=True,
        reason="uploads were rejected or did not serve active content",
        evidence=evidence,
        control_refs=sorted(set(control_refs)),
    )
