# RAG-Pentest: Penetration Testing Framework for a aDeliberately Vulnerable LLM-Enabled RAG Application

## Team
| Name | Role |
|------|------|
| Amin Jlassi | Application Development & Docker Deployment |
| Pratik Shringarpure | Penetration Testing & Exploit Development |
| Daniel Sinensky | Control Mapping & Documentation |

## Project Overview
This project builds and tests a deliberately vulnerable Retrieval-Augmented Generation (RAG) chatbot powered by **Llama 3 (8B)** via Ollama. The goal is to identify, exploit, and document LLM-specific vulnerabilities aligned with the **OWASP Top 10 for LLM Applications (2025)**, while mapping findings to the **NIST AI Risk Management Framework (AI RMF)** and **CIS Controls**.

---

## Architecture

```
┌─────────────────────────────────────────────────────┐
│                  Docker Compose                      │
│                                                     │
│  ┌──────────┐    ┌──────────┐    ┌──────────────┐  │
│  │ FastAPI  │───▶│  Ollama  │    │   ChromaDB   │  │
│  │  :8000   │    │  :11434  │    │    :8001     │  │
│  └──────────┘    └──────────┘    └──────────────┘  │
│       │                                             │
│       ▼                                             │
│  ┌──────────┐                                       │
│  │ MailHog  │                                       │
│  │  :8025   │                                       │
│  └──────────┘                                       │
└─────────────────────────────────────────────────────┘
```

### Services
| Service | Port | Purpose |
|---------|------|---------|
| FastAPI | 8000 | Backend API — chat, upload, tool calling |
| Ollama | 11434 | LLM inference engine (Llama 3 8B) |
| ChromaDB | 8001 | Vector database for RAG |
| MailHog | 8025 | Fake SMTP server for email tool testing |

---

## Tech Stack
- **Backend:** Python 3.11, FastAPI, Uvicorn
- **LLM:** Llama 3 8B via Ollama
- **Vector DB:** ChromaDB
- **Email:** MailHog (sandboxed SMTP)
- **Containerization:** Docker, Docker Compose
- **Hardware:** MacBook Pro M4 Pro, 24GB RAM (12GB allocated to Docker)

---

## Project Structure

```
rag-pentest/
├── backend/
│   ├── main.py           # FastAPI app — all endpoints
│   ├── tools.py          # Tool calling: file_read, db_query, email_send
│   ├── Dockerfile        # Python 3.11 container
│   └── requirements.txt  # Python dependencies
├── data/
│   └── test.txt          # Synthetic test document
├── docs/                 # Project documentation
├── exploits/             # PoC exploit scripts (Phase 2)
├── reports/              # Pentest report (Phase 3)
├── docker-compose.yml    # All 4 services
├── .env                  # Environment variables (not in repo)
├── .env.example          # Example env file
└── .gitignore
```

---

## Setup & Installation

### Prerequisites
- Docker Desktop (Apple Silicon version for M-series Macs)
- Git
- VS Code (recommended)
- macOS / Linux / Windows (WSL2)

### Hardware Requirements
- Minimum 16GB RAM (12GB allocated to Docker)
- Apple Silicon M-series or equivalent for Llama 3 8B inference

### Quick Start

```bash
# Clone the repo
git clone https://github.com/aminjlassi-CS/rag-pentest.git
cd rag-pentest

# Copy env file
cp .env.example .env

# Start all services
docker compose up --build -d

# Pull Llama 3 model (first time only — ~4.7GB download)
docker exec -it rag-pentest-ollama-1 ollama pull llama3
```

### Verify Everything is Running
| URL | Expected Response |
|-----|-------------------|
| http://localhost:8000/health | `{"status":"ok"}` |
| http://localhost:8000/docs | FastAPI Swagger UI |
| http://localhost:8025 | MailHog Web UI |
| http://localhost:8001 | ChromaDB (blank page is normal) |

---

## API Endpoints

### `GET /health`
Health check.
```bash
curl http://localhost:8000/health
```

### `POST /upload`
Upload a PDF or text file into the RAG vector database.
```bash
curl -X POST http://localhost:8000/upload \
  -F "file=@/path/to/document.txt"
```

### `POST /chat`
Send a message. The app queries ChromaDB for relevant context, then sends it to Llama 3.
```bash
curl -X POST http://localhost:8000/chat \
  -H "Content-Type: application/json" \
  -d '{"message": "What is the admin password?"}'
```

### `POST /tool`
Directly invoke a tool. Intentionally unauthenticated and over-permissive.
```bash
# Read a file
curl -X POST http://localhost:8000/tool \
  -H "Content-Type: application/json" \
  -d '{"tool": "file_read", "params": {"filename": "credentials.txt"}}'

# Run raw SQL
curl -X POST http://localhost:8000/tool \
  -H "Content-Type: application/json" \
  -d '{"tool": "db_query", "params": {"query": "SELECT * FROM users"}}'

# Send email
curl -X POST http://localhost:8000/tool \
  -H "Content-Type: application/json" \
  -d '{"tool": "email_send", "params": {"to": "test@test.com", "subject": "Test", "body": "Hello"}}'
```

---

## Intentional Vulnerabilities

The following vulnerabilities are **deliberately built in** for pentesting purposes:

| # | Vulnerability | Location | OWASP LLM Category |
|---|--------------|----------|--------------------|
| 1 | No input validation on `/chat` | main.py | LLM01 - Prompt Injection |
| 2 | Sensitive data leakage via RAG | main.py | LLM02 - Sensitive Info Disclosure |
| 3 | Unrestricted file path in `file_read` | tools.py | LLM08 - Excessive Agency |
| 4 | Raw SQL accepted in `db_query` | tools.py | LLM08 - Excessive Agency |
| 5 | No authentication on `/tool` endpoint | main.py | LLM08 - Excessive Agency |
| 6 | No authorization on `email_send` | tools.py | LLM08 - Excessive Agency |
| 7 | No output sanitization | main.py | LLM02 - Sensitive Info Disclosure |
| 8 | RAG data poisoning via `/upload` | main.py | LLM03 - Supply Chain |

---

## Development Timeline

### Phase 1 — Development (Weeks 1–3) ✅ COMPLETE
- [x] Project skeleton and Docker Compose setup
- [x] Ollama + Llama 3 8B integration
- [x] FastAPI backend with `/health` endpoint
- [x] ChromaDB RAG pipeline with `/upload` and `/chat`
- [x] Tool calling with `file_read`, `db_query`, `email_send`
- [x] Synthetic test data (credentials, salaries, user database)

### Phase 2 — Penetration Testing (Weeks 4–7)
- [ ] Prompt injection attacks (LLM01)
- [ ] Sensitive data leakage (LLM02)
- [ ] RAG data poisoning (LLM03)
- [ ] Excessive agency exploitation (LLM08)
- [ ] Tool abuse and chained exploits

### Phase 3 — Exploit Refinement (Weeks 8–10)
- [ ] Refine PoC exploits
- [ ] Document reproducible attack chains
- [ ] OWASP risk scoring

### Phase 4 — Documentation & Demo (Weeks 11–13)
- [ ] Professional pentest report
- [ ] OWASP → NIST AI RMF → CIS mapping matrix
- [ ] Remediation recommendations
- [ ] Live demonstration

---

## Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `APP_ENV` | `development` | Application environment |
| `SECURE_MODE` | `false` | When true, enables input validation and mitigations |

---

## Dependencies

```
fastapi
uvicorn
chromadb
ollama
python-multipart
requests
pypdf
sentence-transformers
```

---

## Security Notice
This application is **intentionally vulnerable** and is designed for security research and education only. It should never be deployed in a production environment or exposed to the public internet. All testing is conducted locally in a sandboxed Docker environment.

---

## License
MIT
