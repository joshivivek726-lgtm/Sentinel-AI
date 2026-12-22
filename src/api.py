from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from src.rag_llm import ask_question
from src.security_analyzer import analyze_auth_logs
from src.investigation_manager import (
    get_all_investigation_records,
    update_investigation_record
)
import requests
import json

class AskRequest(BaseModel):
    question: str = Field(
        min_length=3,
        max_length=1000,
        description="Cybersecurity question for Sentinel AI"
    )
class InvestigationUpdateRequest(BaseModel):
    status: str | None = Field(
        default=None,
        pattern="^(OPEN|IN_PROGRESS|CLOSED)$"
    )

    notes: str | None = Field(
        default=None,
        min_length=1,
        max_length=5000
    )

# Initialize the FastAPI application
app = FastAPI(
    title="Sentinel AI API",
    description="Secure RAG and MCP Cybersecurity Assistant",
    version="1.0.0"
)

# Allow the local React frontend to communicate with FastAPI
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5174",
        "http://127.0.0.1:5174"
    ],
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH"],
    allow_headers=["*"],
)


# Root endpoint
@app.get("/")
def root():
    return {
        "message": "Welcome to Sentinel AI",
        "status": "running",
        "version": "1.0.0"
    }


# Health endpoint
@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "application": "Sentinel AI"
    }


# Authentication log analysis endpoint
@app.get("/analyze-logs")
def analyze_logs():

    report = analyze_auth_logs()

    if not report["success"]:
        raise HTTPException(
            status_code=500,
            detail="Authentication log analysis failed."
        )

    return report

@app.get("/investigations")
def get_investigations():
    try:
        records = get_all_investigation_records()

        return {
            "success": True,
            "total_investigations": len(records),
            "investigations": records
        }

    except (OSError, ValueError):
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve investigation records."
        )

@app.patch("/investigations/{investigation_id}")
def update_investigation(
    investigation_id: str,
    request: InvestigationUpdateRequest
):
    if request.status is None and request.notes is None:
        raise HTTPException(
            status_code=400,
            detail="At least one field (status or notes) must be provided."
        )

    try:
        updated_record = update_investigation_record(
            investigation_id=investigation_id,
            status=request.status,
            notes=request.notes
        )

        return {
            "success": True,
            "message": "Investigation updated successfully.",
            "investigation": updated_record
        }

    except FileNotFoundError:
        raise HTTPException(
            status_code=404,
            detail="Investigation record not found."
        )

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )

    except (OSError, json.JSONDecodeError):
        raise HTTPException(
            status_code=500,
            detail="Unable to update investigation record."
        )

@app.post("/ask")
def ask_ai(request: AskRequest):

    question = request.question.strip()

    if len(question) < 3:
        raise HTTPException(
            status_code=400,
            detail="Please enter a valid cybersecurity question."
        )

    try:
        result = ask_question(question)

        if not result["success"]:
            raise HTTPException(
                status_code=422,
                detail=result["message"]
            )

        return result

    except HTTPException:
        raise

    except requests.exceptions.ConnectionError:
        raise HTTPException(
            status_code=503,
            detail="Local AI service is unavailable."
        )

    except requests.exceptions.Timeout:
        raise HTTPException(
            status_code=504,
            detail="AI response timed out. Please try again."
        )

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Sentinel AI could not process the question."
        )
