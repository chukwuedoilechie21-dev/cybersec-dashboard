import io
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest  # noqa: E402

from app import create_app  # noqa: E402
from sample_data import write_sample  # noqa: E402


@pytest.fixture()
def client():
    return create_app().test_client()


def test_sample_finds_every_simulated_attack(client):
    data = client.get("/api/sample").get_json()
    found = {a["type"] for a in data["alerts"]}
    assert found == {"Port scan", "SYN flood", "Large outbound transfer", "Cleartext protocol"}
    assert data["summary"]["packets"] > 1500


def test_sample_has_no_false_positive_on_normal_clients(client):
    data = client.get("/api/sample").get_json()
    sources = {a["source"] for a in data["alerts"]}
    assert not any(s.startswith("192.168.1.2") and s != "192.168.1.23" for s in sources)


def test_upload_real_pcap_file(client, tmp_path):
    path = tmp_path / "cap.pcap"
    write_sample(str(path))
    response = client.post("/api/analyze", data={"file": (io.BytesIO(path.read_bytes()), "cap.pcap")},
                           content_type="multipart/form-data")
    assert response.status_code == 200
    assert response.get_json()["source"] == "cap.pcap"


def test_rejects_wrong_file_type(client):
    response = client.post("/api/analyze", data={"file": (io.BytesIO(b"hello"), "notes.txt")},
                           content_type="multipart/form-data")
    assert response.status_code == 400


def test_rejects_missing_file(client):
    assert client.post("/api/analyze").status_code == 400


def test_garbage_capture_returns_error_not_crash(client):
    response = client.post("/api/analyze", data={"file": (io.BytesIO(b"not a pcap at all"), "bad.pcap")},
                           content_type="multipart/form-data")
    assert response.status_code == 422
