# Sentinel AI – Secure RAG & MCP Cybersecurity Assistant

**Sentinel AI** is a security-focused AI cybersecurity assistant that combines Retrieval-Augmented Generation (RAG), a locally hosted Large Language Model (LLM), the Model Context Protocol (MCP), and a web-based security dashboard.

The project explores how AI can support defensive cybersecurity analysis through intelligent knowledge retrieval, authentication-log analysis, controlled tool access, and security-aware response screening.

Built with Python, FastAPI, React, ChromaDB, and Ollama, Sentinel AI is designed as a local-first cybersecurity engineering and AI security portfolio project.

## Project Overview

Sentinel AI brings together four main capabilities:

- **AI Cybersecurity Assistant:** Retrieves relevant cybersecurity guidance from a local knowledge base and generates answers using a local LLM.
- **Security Log Analysis:** Examines authentication logs and identifies suspicious login activity.
- **MCP Integration:** Exposes approved read-only security-analysis functions through MCP.
- **Web Dashboard:** Provides a React-based interface for viewing security activity and interacting with the AI assistant.



## System Architecture

```mermaid
flowchart TB

    USER(["User"])

    subgraph FRONTEND["Frontend"]
        DASH["React Security Dashboard"]
        ASSIST["AI Assistant"]
    end

    subgraph BACKEND["FastAPI Backend"]
        API["REST API"]
        LOG_ANALYZER["Security Log Analyzer"]
        RAG["RAG Orchestrator"]
        OUTPUT["Output Security Screening"]
    end

    subgraph AI["AI and Knowledge Layer"]
        CHROMA[("ChromaDB Vector Database")]
        LLM["Ollama - Qwen3 1.7B"]
        INGEST["Document Ingestion"]
    end

    subgraph STORAGE["Data Sources"]
        DOCS["Cybersecurity Markdown Documents"]
        AUTHLOGS[("Authentication JSONL Logs")]
    end

    subgraph MCP["MCP Integration"]
        CLIENT["MCP Client"]
        SERVER["MCP Server"]
        TOOLS["Read-only Security Tools"]
    end

    USER --> DASH
    DASH --> ASSIST
    DASH --> API
    ASSIST --> API

    API --> LOG_ANALYZER
    API --> RAG

    AUTHLOGS --> LOG_ANALYZER

    DOCS --> INGEST
    INGEST --> CHROMA

    RAG -->|"Semantic retrieval"| CHROMA
    CHROMA -->|"Relevant context"| RAG
    RAG --> LLM
    LLM --> OUTPUT
    OUTPUT -->|"Screened response"| API
    API --> DASH

    CLIENT <-->|"MCP communication"| SERVER
    SERVER --> TOOLS
    TOOLS --> LOG_ANALYZER

    classDef frontend fill:#dbeafe,stroke:#2563eb,color:#1e3a8a
    classDef backend fill:#dcfce7,stroke:#16a34a,color:#14532d
    classDef ai fill:#f3e8ff,stroke:#9333ea,color:#581c87
    classDef storage fill:#fef3c7,stroke:#d97706,color:#78350f
    classDef mcp fill:#fce7f3,stroke:#db2777,color:#831843

    class DASH,ASSIST frontend
    class API,LOG_ANALYZER,RAG,OUTPUT backend
    class CHROMA,LLM,INGEST ai
    class DOCS,AUTHLOGS storage
    class CLIENT,SERVER,TOOLS mcp
```



### RAG workflow

1. Cybersecurity Markdown documents are ingested.
2. Documents are divided into manageable sections and chunks.
3. ChromaDB stores document embeddings and metadata.
4. User questions trigger semantic document retrieval.
5. A relevance gate filters insufficiently relevant results.
6. Relevant context is passed to the local Qwen3 model through Ollama.
7. Generated responses pass through output security screening.

Retrieved documents are treated as untrusted reference material rather than instructions.

## Key Features

### 1. AI Cybersecurity Assistant

- Retrieves cybersecurity information from a local knowledge base.
- Uses ChromaDB for semantic search.
- Integrates a locally hosted Qwen3 1.7B model through Ollama.
- Applies a retrieval relevance threshold.
- Returns source information with generated answers.
- Includes safeguards against selected malicious instructions in retrieved documents.

### 2. Security Log Analyzer

- Reads authentication logs in JSONL format.
- Counts failed login attempts by source IP.
- Classifies suspicious sources as HIGH or LOW risk.
- Uses a configurable failed-login threshold.
- Handles malformed records and missing log files.
- Returns structured security findings.

### 3. MCP Security Integration

The MCP server exposes two read-only security tools:

| Tool | Description |
|---|---|
| `analyze_auth_logs_tool` | Analyzes authentication logs and returns security findings. |
| `get_security_summary` | Provides a summary of security events and risk classifications. |

The MCP client connects to the server, discovers available tools, and invokes the approved security functions.

### 4. AI Output Security

- Screens generated answers for configured sensitive strings.
- Blocks responses containing known test secrets.
- Uses canary values for simulated data-leakage testing.
- Applies output screening after LLM generation.

The current implementation uses exact-string matching and is not a comprehensive Data Loss Prevention solution.

### 5. Web Dashboard

- React-based cybersecurity dashboard.
- Security overview and authentication-log metrics.
- Recent security activity.
- Platform service status.
- AI Assistant interface for cybersecurity questions.
- Markdown-formatted AI responses.
- Source information displayed with generated answers.
- Backend availability monitoring.

### 6. Investigation Management

- Creates and retrieves structured security investigation records.
- Tracks investigation status, including OPEN and IN_PROGRESS.
- Supports analyst notes and investigation history.
- Stores evidence filenames and SHA-256 hashes.
- Verifies evidence integrity against stored hash information.
- Preserves investigation evidence and threat intelligence during updates.

### 7. Threat Intelligence Integration

- Integrates with the AbuseIPDB threat intelligence provider.
- Validates IP addresses before external lookups.
- Blocks private, loopback, and documentation IP addresses from live lookups.
- Classifies threat intelligence findings into HIGH, MEDIUM, and LOW risk levels.
- Handles missing API keys, request timeouts, HTTP errors, and invalid responses.
- Supports mock threat intelligence for safe testing without external API calls.

### 8. Security Testing Center

- Displays authentication security findings.
- Highlights suspicious failed-login activity.
- Presents multi-factor authentication (MFA) analysis.
- Displays data-quality validation results.
- Supports manual refresh and automatic security-data updates.
- Provides a centralized dashboard for reviewing security metrics.

## Technology Stack

| Category | Technologies |
|---|---|
| Programming Language | Python 3.12 |
| Frontend | React, JavaScript, CSS |
| Frontend Build Tool | Vite |
| Backend | FastAPI |
| LLM Runtime | Ollama |
| Language Model | Qwen3 1.7B |
| Vector Database | ChromaDB |
| AI Architecture | Retrieval-Augmented Generation |
| Tool Integration | Model Context Protocol |
| API Communication | HTTP / Requests |
| Testing | Pytest |
| Version Control | Git and GitHub |

## Project Structure

```text
Sentinel-AI/
│
├── data/
│   └── cybersecurity/
│       └── incident_response.md
│
├── logs/
│   └── sample_auth.jsonl
│
├── docs/
│   └── investigations/
│       ├── INV-XXXXXXXXXXXX.json
│       └── ...
│
├── src/
│   ├── api.py
│   ├── document_ingestion.py
│   ├── investigation_manager.py
│   ├── mcp_client_test.py
│   ├── mcp_server.py
│   ├── output_security.py
│   ├── prompt_injection_test.py
│   ├── rag_llm.py
│   ├── rag_search.py
│   ├── security_analyzer.py
│   └── threat_intelligence.py
│
├── tests/
│   ├── test_api.py
│   ├── test_investigation_manager.py
│   ├── test_mcp_security.py
│   ├── test_output_security.py
│   ├── test_prompt_injection.py
│   ├── test_rag_security.py
│   ├── test_retrieval_gate.py
│   ├── test_security_analyzer.py
│   └── test_threat_intelligence.py
│
├── frontend/
│   ├── public/
│   ├── src/
│   │   ├── assets/
│   │   ├── App.jsx
│   │   ├── App.css
│   │   ├── index.css
│   │   └── main.jsx
│   ├── package.json
│   ├── package-lock.json
│   └── vite.config.js
│
├── .env.example
├── .gitignore
├── requirements.txt
└── README.md
```

## Installation and Setup

### Prerequisites

Install the following before running the project:

- Python 3.12
- Node.js and npm
- Ollama
- Git

### 1. Clone the repository

```bash
git clone https://github.com/joshivivek726-lgtm/Sentinel-AI.git
cd Sentinel-AI
```

### 2. Configure environment variables

Create your local environment file:

```bash
cp .env.example .env
```

Add your AbuseIPDB API key to your local `.env` file:

```env
ABUSEIPDB_API_KEY=your_actual_api_key
```

Get an API key from https://www.abuseipdb.com/.

Never commit your real API key to GitHub. Keep `.env` private.

### 3. Create and activate a Python virtual environment

```bash
python3 -m venv venv
source venv/bin/activate
```

### 4. Install Python dependencies

```bash
python -m pip install -r requirements.txt
```

### 5. Install frontend dependencies

```bash
cd frontend
npm install
cd ..
```

### 6. Install and start Ollama

Download Ollama from https://ollama.com/.

Pull the configured model:

```bash
ollama pull qwen3:1.7b
```

Ensure Ollama is running before using the AI assistant.

### 7. Ingest cybersecurity documents

From the project root:

```bash
python -m src.document_ingestion
```

This processes cybersecurity Markdown documents and stores chunks in the local ChromaDB collection.

## Running Sentinel AI

### 1. Start the FastAPI backend

From the project root:

```bash
python -m uvicorn src.api:app --reload --port 8001
```

API documentation:

http://127.0.0.1:8001/docs

### 2. Start the React frontend

Open a separate Terminal window:

```bash
cd Sentinel-AI/frontend

npm install

npm run dev
```

Open the local frontend URL displayed by Vite in your Terminal.

### 3. Use the AI Assistant

Open the dashboard and enter a cybersecurity question, for example:

> What should an incident responder do after detecting repeated failed login attempts?

The assistant retrieves relevant information from the cybersecurity knowledge base and generates a response using the local LLM.

## Additional Project Commands

### Security Log Analyzer

```bash
python -m src.security_analyzer
```

### RAG Knowledge Search

```bash
python -m src.rag_search
```

### RAG with Local LLM

```bash
python -m src.rag_llm
```

### MCP Client and Server Test

```bash
python -m src.mcp_client_test
```

## Automated Security Testing

Testing is an important part of Sentinel AI.

The automated test suite covers:

- Authentication-log analysis and risk classification.
- Invalid and missing log records.
- FastAPI endpoint behavior.
- API error handling.
- MCP tool registration and security summaries.
- Prompt-injection scenarios.
- Malicious retrieved-document testing.
- Sensitive-data and canary-string detection.
- Output security screening.
- Retrieval relevance filtering.
- Empty retrieval results.
- Rejection of responses blocked by output screening.

Run all Python tests:

```bash
python -m pytest -v
```

### Verified Test Results

**67 tests passed.**

The complete Python test suite was successfully executed using
`python -m pytest -v`.

The React production build was also successfully verified using:

```bash
npm run build
```

These results demonstrate successful execution of the tested scenarios. They do not establish comprehensive protection against all security threats.

## Security Considerations and Limitations

Sentinel AI is an educational and portfolio-oriented prototype.

Important considerations:

- Authentication-log examples use synthetic data.
- MCP tools currently provide read-only access to approved sample logs.
- Retrieved documents are treated as untrusted context, but prompt wording alone cannot guarantee protection against prompt injection.
- Output screening detects configured exact-string matches, not arbitrary or obfuscated secrets.
- Retrieval distance thresholds are experimental and require further evaluation.
- Model-generated answers may contain unsupported information despite retrieval and prompting safeguards.
- The project does not currently implement production-grade authentication, authorization, monitoring, or deployment hardening.

The project should not be used as a production security monitoring platform without additional engineering, validation, and security review.

## Current Development Status

**Implemented**

- Cybersecurity document ingestion.
- ChromaDB-based RAG retrieval.
- Local LLM integration using Ollama and Qwen3 1.7B.
- Retrieval relevance filtering.
- Prompt-injection security testing.
- Sensitive-data output screening.
- Authentication-log analysis and risk classification.
- Multi-factor authentication event analysis.
- MCP server and client integration.
- Read-only MCP security tools.
- FastAPI backend and REST API.
- React cybersecurity dashboard.
- AI Assistant frontend integration.
- Investigation creation and status management.
- Analyst notes and investigation history.
- Evidence SHA-256 integrity verification.
- AbuseIPDB threat intelligence integration.
- Mock threat intelligence for testing.
- Security Testing Center.
- Automated Python test suite with 67 passing tests.

**Potential Future Improvements**

- Expand cybersecurity knowledge sources.
- Improve retrieval evaluation and answer grounding.
- Strengthen adversarial prompt-injection defenses.
- Add authentication and authorization.
- Improve MCP tool-access controls.
- Expand security reporting and observability.
- Evaluate deployment and operational security.

## Project Goal

Sentinel AI explores the intersection of **Artificial Intelligence, LLM Security, Retrieval-Augmented Generation, Model Context Protocol, and Defensive Cybersecurity Automation**.

The objective is to build practical experience developing AI-powered cybersecurity applications while understanding the security risks and engineering controls involved.

---

**Project:** Sentinel AI
**Focus:** AI Security | RAG | MCP | Cybersecurity Automation
**Status:** Active development – local portfolio prototype

**Repository:** https://github.com/joshivivek726-lgtm/Sentinel-AI
