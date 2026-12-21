import requests
from fastapi.testclient import TestClient
from src.api import app

client = TestClient(app)


def test_root_endpoint():
    response = client.get("/")

    assert response.status_code == 200
    assert response.json()["status"] == "running"


def test_health_endpoint():
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_analyze_logs_endpoint():
    response = client.get("/analyze-logs")

    assert response.status_code == 200

    data = response.json()

    assert data["success"] is True
    assert data["total_events"] == 12
    assert len(data["failed_login_sources"]) == 2

    # Verify MFA monitoring.
    assert data["total_mfa_failed"] == 3
    assert data["total_mfa_successful"] == 1
    assert len(data["mfa_findings"]) == 2
    
def test_ask_endpoint_success(monkeypatch):
    def mock_ask_question(question):
        return {
            "success": True,
            "answer": "Investigate the source IP and review login activity.",
            "sources": [
                {
                    "source": "data/cybersecurity/incident_response.md",
                    "chunk_index": 0,
                    "distance": 0.6048
                }
            ],
            "message": "Answer generated successfully."
        }

    monkeypatch.setattr(
        "src.api.ask_question",
        mock_ask_question
    )

    response = client.post(
        "/ask",
        json={
            "question": "How should I investigate failed logins?"
        }
    )

    assert response.status_code == 200

    data = response.json()

    assert data["success"] is True
    assert "source IP" in data["answer"]
    assert len(data["sources"]) == 1


def test_ask_endpoint_rejects_irrelevant_question(monkeypatch):
    def mock_ask_question(question):
        return {
            "success": False,
            "answer": None,
            "sources": [],
            "message": "Retrieved information is not sufficiently relevant."
        }

    monkeypatch.setattr(
        "src.api.ask_question",
        mock_ask_question
    )

    response = client.post(
        "/ask",
        json={"question": "How do I bake a cake?"}
    )

    assert response.status_code == 422
    assert "not sufficiently relevant" in response.json()["detail"]


def test_ask_endpoint_rejects_whitespace_question():
    response = client.post(
        "/ask",
        json={"question": "   "}
    )

    assert response.status_code == 400
    assert "valid cybersecurity question" in response.json()["detail"]


def test_ask_endpoint_handles_ollama_connection_error(monkeypatch):
    def mock_ask_question(question):
        raise requests.exceptions.ConnectionError()

    monkeypatch.setattr(
        "src.api.ask_question",
        mock_ask_question
    )

    response = client.post(
        "/ask",
        json={
            "question": "How do I investigate suspicious login attempts?"
        }
    )

    assert response.status_code == 503
    assert response.json()["detail"] == "Local AI service is unavailable."
