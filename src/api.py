from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from src.rag_llm import ask_question
from src.security_analyzer import analyze_auth_logs
import requests

class AskRequest(BaseModel):
    question: str = Field(
        min_length=3,
        max_length=1000,
        description="Cybersecurity question for Sentinel AI"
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
    allow_methods=["GET", "POST"],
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
