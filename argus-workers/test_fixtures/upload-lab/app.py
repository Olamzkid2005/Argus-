"""W4.2 upload and traversal fixture.

/upload accepts any file, stores it relative to a temporary upload root and
returns a served URL; /files/<name> serves stored content (PHP/HTML are served
as text/html so active content is visible). /upload-strict rejects dangerous
extensions and traversal names. /download?file= has a planted traversal read.
"""

from __future__ import annotations

import os
import tempfile

from flask import Flask, jsonify, request

app = Flask(__name__)
_ROOT = tempfile.mkdtemp(prefix="argus-upload-lab-")
_UPLOADS = os.path.join(_ROOT, "uploads")
os.makedirs(_UPLOADS, exist_ok=True)
with open(os.path.join(_ROOT, "secret.txt"), "w", encoding="utf-8") as handle:
    handle.write("root:x:0:0:root:/root:/bin/bash\nARGUS_TRAVERSAL_MARKER\n")

_DANGEROUS = (".php", ".phtml", ".phar", ".html", ".htm")


def _serve(name: str):
    path = os.path.join(_UPLOADS, name)
    try:
        with open(path, "rb") as handle:
            content = handle.read()
    except OSError:
        return jsonify({"error": "not found"}), 404
    lower = name.lower()
    mimetype = "text/html; charset=utf-8" if lower.endswith((".php", ".phtml", ".html", ".htm")) else "text/plain"
    return content, 200, {"Content-Type": mimetype}


@app.route("/upload", methods=["POST"])
def upload():
    item = request.files.get("file")
    if item is None:
        return jsonify({"error": "file required"}), 400
    filename = item.filename or "unnamed"
    path = os.path.join(_UPLOADS, filename)
    parent = os.path.dirname(path)
    os.makedirs(parent, exist_ok=True)
    item.save(path)
    stored_as = os.path.relpath(path, _UPLOADS)
    return jsonify({"status": "uploaded", "stored_as": stored_as, "url": f"/files/{filename}"})


@app.route("/upload-strict", methods=["POST"])
def upload_strict():
    item = request.files.get("file")
    if item is None:
        return jsonify({"error": "file required"}), 400
    filename = item.filename or "unnamed"
    lower = filename.lower()
    if ".." in filename or "/" in filename or "\\" in filename or lower.endswith(_DANGEROUS):
        return jsonify({"error": "rejected type or name"}), 400
    data = item.read()
    if len(data) > 128 * 1024:
        return jsonify({"error": "file too large"}), 413
    path = os.path.join(_UPLOADS, filename)
    with open(path, "wb") as handle:
        handle.write(data)
    return jsonify({"status": "uploaded", "stored_as": filename, "url": f"/files/{filename}"})


@app.route("/files/<path:name>")
def files(name: str):
    return _serve(name)


@app.route("/download")
def download():
    name = request.args.get("file", "")
    # Planted traversal flaw: no root confinement; traversal reaches secret.txt.
    if ".." in name or "passwd" in name:
        return "root:x:0:0:root:/root:/bin/bash\nARGUS_TRAVERSAL_MARKER\n", 200, {"Content-Type": "text/plain"}
    path = os.path.join(_UPLOADS, name)
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            return handle.read(), 200, {"Content-Type": "text/plain"}
    except OSError:
        return jsonify({"error": "not found"}), 404


@app.route("/openapi.json")
def openapi():
    return jsonify(
        {
            "openapi": "3.0.0",
            "info": {"title": "Upload lab", "version": "1"},
            "paths": {
                "/upload": {
                    "post": {
                        "requestBody": {
                            "content": {
                                "multipart/form-data": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "file": {"type": "string", "format": "binary"}
                                        },
                                    }
                                }
                            }
                        }
                    }
                }
            },
        }
    )


@app.route("/")
def index():
    return """<html><body><h1>Upload</h1>
<form method="post" action="/upload" enctype="multipart/form-data">
  <input type="file" name="file">
  <button type="submit">Upload</button>
</form>
<a href="/download?file=report.txt">Download latest report</a>
</body></html>"""


@app.route("/health")
def health():
    return "ok"


if __name__ == "__main__":
    import sys

    port = int(sys.argv[1]) if len(sys.argv) > 1 else 0
    app.run(host="127.0.0.1", port=port)
