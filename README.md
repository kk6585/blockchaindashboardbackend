# Blockchain Transaction Intelligence Backend

Python backend for converting decoded blockchain transaction JSON into explainable compliance intelligence.

It supports the requirement layers:

- Decode and normalize blockchain transaction JSON.
- Map wallets to clients and KYC context.
- Understand smart contract function business meaning.
- Detect configurable anomalies and calculate explainable risk.
- Generate role-specific narratives for compliance officers, relationship managers, external auditors, and FCA examiners.
- Create investigations, timelines, search results, and HTML/PDF report exports.

## Run

```powershell
cd "C:\Users\Krishna\OneDrive\Documents\Blockchain Dashboard\backend"
py backend.py
```

Then use:

```text
http://127.0.0.1:8788/api/health
```

## Main Endpoints

- `GET /api/domain-model`
- `GET /api/clients`
- `GET /api/clients/{clientId}`
- `GET /api/wallets/{address}`
- `GET /api/contracts`
- `GET /api/risk-rules`
- `POST /api/transactions/upload`
- `GET /api/transactions`
- `GET /api/transactions/{transactionId}`
- `POST /api/risk-score`
- `POST /api/detect-anomalies`
- `POST /api/generate-narrative`
- `POST /api/timeline`
- `POST /api/investigation`
- `GET /api/report/html`
- `GET /api/report/pdf`
- `GET /api/search`

## Optional Integrations

Create `.env` from `.env.example`.

`OPENAI_API_KEY` enables OpenAI-backed narratives when `LLM_PROVIDER=openai`.

Gemini is also supported:

```text
LLM_PROVIDER=gemini
GEMINI_API_KEY=your_gemini_key
GEMINI_MODEL=gemini-2.0-flash
```

Local Ollama is supported without cloud API quota:

```text
LLM_PROVIDER=ollama
OLLAMA_BASE_URL=http://127.0.0.1:11434
OLLAMA_MODEL=phi3:mini
```

Without a configured LLM key, the backend returns deterministic fallback narratives.

`ETH_RPC_URL` enables Ethereum JSON-RPC preview/import endpoints.
