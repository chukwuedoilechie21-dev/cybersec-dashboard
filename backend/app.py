"""Flask API for the dashboard.

GET  /api/sample   analyze a built-in synthetic capture
POST /api/analyze  analyze an uploaded .pcap / .pcapng file (form field "file")
"""
import os
import tempfile

from flask import Flask, jsonify, request

from analysis import analyze
from pcap_reader import read_capture
from sample_data import write_sample

MAX_UPLOAD_BYTES = 20 * 1024 * 1024
ALLOWED_EXTENSIONS = {".pcap", ".pcapng", ".cap"}


def create_app():
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_BYTES

    def analyze_file(path):
        records, skipped = read_capture(path)
        return analyze(records, skipped)

    @app.get("/api/sample")
    def sample():
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "sample.pcap")
            write_sample(path)
            result = analyze_file(path)
        result["source"] = "Synthetic sample capture (generated, not real traffic)"
        return jsonify(result)

    @app.post("/api/analyze")
    def upload():
        file = request.files.get("file")
        if file is None or not file.filename:
            return jsonify({"error": "No file uploaded."}), 400
        extension = os.path.splitext(file.filename)[1].lower()
        if extension not in ALLOWED_EXTENSIONS:
            return jsonify({"error": "Please upload a .pcap or .pcapng file."}), 400
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "upload" + extension)  # never use the client's filename on disk
            file.save(path)
            try:
                result = analyze_file(path)
            except Exception:
                return jsonify({"error": "Could not read that capture file."}), 422
        result["source"] = file.filename
        return jsonify(result)

    @app.errorhandler(413)
    def too_large(_):
        return jsonify({"error": "File is too large (limit 20 MB)."}), 413

    return app


app = create_app()

if __name__ == "__main__":
    app.run(port=5000, debug=False)
