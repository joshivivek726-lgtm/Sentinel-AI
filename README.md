# Sentinel AI – Secure RAG & MCP Cybersecurity Assistant

**Sentinel AI** is a Python-based cybersecurity assistant that combines Retrieval-Augmented Generation (RAG), a locally running Large Language Model (LLM), and the Model Context Protocol (MCP).

The project explores how AI can support cybersecurity analysis while incorporating security-aware prompting, controlled tool access, and automated testing.

## Project Objectives

- Build a cybersecurity knowledge assistant using RAG.
- Integrate a locally running LLM using Ollama.
- Analyze authentication logs and identify suspicious login activity.
- Expose approved security-analysis functions through an MCP server.
- Test selected AI security risks, including prompt injection and sensitive-data leakage.

## Technology Stack

| Category | Technologies |
|---|---|
| Programming Language | Python 3.12 |
| LLM Runtime | Ollama |
| Language Model | Qwen 3 1.7B |
| Vector Database | ChromaDB |
| AI Architecture | Retrieval-Augmented Generation (RAG) |
| Tool Integration | Model Context Protocol (MCP) |
| Testing | Pytest |
| HTTP Requests | Requests |
| Environment Configuration | python-dotenv |
| Development Environment | macOS |

## Architecture Overview

Sentinel AI consists of three main components.

### 1. Cybersecurity Knowledge Assistant (RAG)

- Uses ChromaDB as a persistent vector database.
- Stores cybersecurity knowledge for semantic retrieval.
- Retrieves relevant information based on user questions.
- Passes retrieved context to the local Qwen 3 model through Ollama.
- Generates responses grounded in retrieved cybersecurity information.

### 2. Security Log Analyzer

- Reads a sample authentication log in JSONL format.
- Counts failed login attempts by source IP address.
- Classifies sources as HIGH or LOW risk using a configurable threshold.
- Handles malformed JSON records and missing source IP addresses.
- Returns structured security findings.

### 3. MCP Security Server

The MCP server exposes approved security-analysis functions to MCP clients.

Available tools:

- `analyze_auth_logs_tool` – Analyzes authentication logs and returns findings.
- `get_security_summary` – Provides a summary of suspicious sources and risk classifications.

Both tools use read-only access to the sample authentication log.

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
│   ├── security_analyzer.py
│   ├── rag_search.py
│   ├── rag_llm.py
│   ├── prompt_injection_test.py
│   ├── mcp_server.py
│   └── mcp_client_test.py
│
├── tests/
│   ├── test_security_analyzer.py
│   ├── test_prompt_injection.py
│   └── test_mcp_security.py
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

Replace `YOUR_GITHUB_REPOSITORY_URL` with the repository URL when the project is published.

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

Ensure Ollama is running before executing the LLM integration.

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

Current security-focused tests include:

- Detection of invalid authentication log records.
- Verification of failed-login risk thresholds.
- Safe error handling when log files are unavailable.
- Verification of MCP tool registration and security summaries.
- Prompt-injection testing using a controlled test document.
- Canary-string detection to check for disclosure of a test secret.

### Run the automated test suite

```bash
python -m pytest -v
```

### Current Test Results

**8 automated tests passed.**

These tests validate the current implementation and selected security scenarios. They do not establish complete protection against all prompt-injection attacks or production security risks.

## Security Considerations

- The sample authentication logs use synthetic data and documentation-only IP addresses.
- The current MCP tools provide read-only access to the approved sample log.
- The failed-login threshold is configurable and is an educational demonstration, not a universal security policy.
- Retrieved documents are treated as untrusted context in the LLM prompting approach.
- Prompt-injection testing currently covers selected scenarios and should be expanded.
- The project is a learning and portfolio prototype, not a production-ready security monitoring platform.

## Current Development Status

Implemented:

- Authentication log analysis.
- RAG retrieval using ChromaDB.
- Local LLM integration using Ollama.
- MCP server and client integration.
- Basic prompt-injection testing.
- Automated security and functional tests.
- Dependency and Git ignore configuration.

Planned improvements:

- Expand cybersecurity document ingestion.
- Improve RAG retrieval evaluation.
- Add more prompt-injection and data-leakage test cases.
- Strengthen MCP input validation and tool-access controls.
- Add an API layer and a user interface.
- Improve reporting and security observability.

## Project Goal

The goal of Sentinel AI is to explore the intersection of **Artificial Intelligence, Retrieval-Augmented Generation, Model Context Protocol, and Cybersecurity** through a practical, security-focused engineering project.

---

**Project:** Sentinel AI
**Focus:** AI Security | RAG | MCP | CybersecurityAutomation
**Status:** In Development
