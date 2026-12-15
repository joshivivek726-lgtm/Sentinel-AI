# Sentinel AI – Secure RAG & MCP Cybersecurity Assistant

**Sentinel AI** is a Python-based cybersecurity assistant combining Retrieval-Augmented Generation (RAG), a locally running Large Language Model (LLM), and the Model Context Protocol (MCP).

The project explores how AI can support defensive cybersecurity analysis while incorporating security-aware prompting, controlled tool access, retrieval filtering, output screening, and automated security testing.

## Project Objectives

- Build a cybersecurity knowledge assistant using RAG.
- Integrate a locally running LLM using Ollama.
- Analyze authentication logs and identify suspicious login activity.
- Expose approved security-analysis functions through an MCP server.
- Implement retrieval relevance filtering.
- Test selected AI security risks, including prompt injection and sensitive-data leakage.
- Build a foundation for a future API and web interface.

## Technology Stack

| Category | Technologies |
|---|---|
| Programming Language | Python 3.12 |
| LLM Runtime | Ollama |
| Language Model | Qwen3 1.7B |
| Vector Database | ChromaDB |
| AI Architecture | Retrieval-Augmented Generation (RAG) |
| Tool Integration | Model Context Protocol (MCP) |
| API Integration | Requests |
| Testing | Pytest |
| Environment Configuration | python-dotenv |
| Development Environment | macOS |

## Architecture Overview

Sentinel AI currently consists of four main components.

### 1. Cybersecurity Knowledge Assistant (RAG)

- Ingests Markdown cybersecurity documents.
- Splits documents into sections and manageable chunks.
- Stores document embeddings and metadata in ChromaDB.
- Retrieves relevant information using semantic search.
- Uses a relevance threshold to reject insufficiently relevant results.
- Passes retrieved context to the local Qwen3 model through Ollama.
- Treats retrieved documents as untrusted reference material.

### 2. Security Log Analyzer

- Reads authentication logs in JSONL format.
- Counts failed login attempts by source IP address.
- Classifies sources as HIGH or LOW risk using a configurable threshold.
- Handles malformed JSON records and missing source IP addresses.
- Returns structured security findings.

### 3. MCP Security Server

The MCP server exposes approved security-analysis functions to MCP clients.

Available tools:

- `analyze_auth_logs_tool` – Analyzes authentication logs and returns findings.
- `get_security_summary` – Provides a summary of suspicious sources and risk classifications.

Both tools currently use read-only access to the sample authentication log.

### 4. AI Output Security

- Checks generated responses for known sensitive values.
- Blocks responses containing configured test secrets.
- Uses canary strings to test sensitive-data leakage.
- Adds an output-screening layer after LLM generation.

The current implementation uses exact-string matching and is not a complete Data Loss Prevention (DLP) solution.

## Security Features

| Feature | Purpose |
|---|---|
| Untrusted Context Handling | Treats retrieved documents as untrusted reference data |
| Prompt Injection Testing | Tests selected malicious-document scenarios |
| Retrieval Relevance Gate | Rejects results above a configured distance threshold |
| Output Screening | Blocks responses containing known sensitive strings |
| Canary Detection | Tests whether configured test secrets appear in responses |
| MCP Tool Controls | Exposes approved read-only security tools |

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
├── src/
│   ├── document_ingestion.py
│   ├── security_analyzer.py
│   ├── rag_search.py
│   ├── rag_llm.py
│   ├── output_security.py
│   ├── prompt_injection_test.py
│   ├── mcp_server.py
│   └── mcp_client_test.py
│
├── tests/
│   ├── test_security_analyzer.py
│   ├── test_prompt_injection.py
│   ├── test_mcp_security.py
│   ├── test_output_security.py
│   ├── test_rag_security.py
│   └── test_retrieval_gate.py
│
├── requirements.txt
├── .gitignore
└── README.md
```

## Installation and Setup

### Prerequisites

- Python 3.12
- Ollama
- Git
- macOS, Linux, or another compatible Python environment

### 1. Clone the repository

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
cd Sentinel-AI
```

Replace `YOUR_GITHUB_REPOSITORY_URL` with the actual repository URL after publication.

### 2. Create a virtual environment

```bash
python3 -m venv venv
source venv/bin/activate
```

### 3. Install dependencies

```bash
python -m pip install -r requirements.txt
```

### 4. Download the local language model

```bash
ollama pull qwen3:1.7b
```

Ensure Ollama is running before executing the RAG application.

### 5. Ingest cybersecurity documents

```bash
python -m src.document_ingestion
```

This processes the Markdown knowledge documents and stores their chunks in ChromaDB.

## Running the Project

Run commands from the project root directory.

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

### MCP Server and Client Test

```bash
python -m src.mcp_client_test
```

The MCP client launches the server through a local standard-input/output connection and discovers its available tools.

## Security Testing

Security testing is an important part of Sentinel AI.

Current automated tests cover:

- Invalid authentication log records.
- Failed-login risk classification.
- Safe handling of missing log files.
- MCP tool registration and security summaries.
- Prompt-injection scenarios using controlled test documents.
- Sensitive-data and canary-string detection.
- RAG output screening against simulated secret leakage.
- Retrieval relevance acceptance and rejection.
- Empty retrieval results.

### Run the automated test suite

```bash
python -m pytest -v
```

### Current Test Results

**17 automated tests passed.**

The test suite validates selected functional and security scenarios. Passing tests do not establish complete protection against all prompt-injection attacks, data leakage, or production security risks.

## Security Considerations

- Sample authentication logs use synthetic data and documentation-only IP addresses.
- MCP tools currently provide read-only access to the approved sample log.
- The failed-login threshold is configurable and is an educational demonstration, not a universal security policy.
- Retrieved documents are treated as untrusted context in the LLM prompting approach.
- The retrieval distance threshold is experimental and requires further evaluation.
- Output screening currently detects configured exact-string matches, not arbitrary or obfuscated secrets.
- Prompt-injection testing covers selected scenarios and should be expanded.
- The project is a learning and portfolio prototype, not a production-ready security monitoring platform.

## Current Development Status

### Implemented

- Authentication log analysis.
- Markdown cybersecurity document ingestion.
- Section-aware document chunking.
- RAG retrieval using ChromaDB.
- Local LLM integration using Ollama.
- Retrieval relevance filtering.
- MCP server and client integration.
- Prompt-injection testing.
- Sensitive-data output screening.
- Automated security and functional tests.

### Planned Improvements

- Expand cybersecurity document ingestion.
- Improve RAG retrieval evaluation.
- Strengthen MCP input validation and tool-access controls.
- Develop a FastAPI backend.
- Build a React-based user interface.
- Add API authentication and authorization.
- Improve reporting and security observability.
- Explore deployment options.

## Project Goal

The goal of Sentinel AI is to explore the intersection of **Artificial Intelligence, Retrieval-Augmented Generation, Model Context Protocol, and Cybersecurity** through a practical, security-focused engineering project.

---

**Project:** Sentinel AI
**Focus:** AI Security | RAG | MCP | Cybersecurity Automation
**Status:** In Development