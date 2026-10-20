# EVIDENCEOS: Evidence-First Intrusion Investigation Workbench

A distinctive digital forensics instrument and multi-agent incident investigation framework for explainable intrusion detection. Built on empirical network telemetry, leak-free scikit-learn models, and cryptographic evidence registries.

---

## EVIDENCEOS Design & Architecture Philosophy

- **Forensic Case File Aesthetics**: Replaces generic dark SOC dashboards with a warm ivory (`#fcfbf9`), dark ink (`#1c1917`), and editorial serif display typography design language.
- **Strict Evidentiary Grounding**: Every finding, claim, and hypothesis must cite immutable evidence identifiers (`EVD-UID`) traceable to raw CSV telemetry offsets and SHA-256 digests.
- **Multi-Modal Verification**: Findings clearly distinguish *Observed Facts*, *Model Predictions*, *AI Interpretations*, *Verified Conclusions*, and *Contradicted Hypotheses* using both icons and text tags.
- **Three-Column Investigation Studio**:
  1. **Evidence Register**: Search, filter, and inspect immutable raw flow and syslog records.
  2. **Event Correlation Timeline**: Chronological event sequence with distinct markers, 5-tuples, and linked incident narrative.
  3. **Agent Findings**: 7 specialized agents reporting validated claims, confidence metrics, and flagged investigative gaps.

1. **Intrusion Detection**: High-performance scikit-learn models (Random Forest, Logistic Regression) with leak-free preprocessing, class imbalance reporting, and held-out test evaluations.
2. **Multi-Agent Orchestration**: 7 specialized agents (Data Collection, Detection, Network Analysis, Log Investigation, Explanation, Verification, and Incident Reporting) running with deterministic and optional Gemini LLM backends.
3. **Forensic Evidence Registry**: Every observation, prediction, and conclusion is linked to immutable evidence identifiers (`EVD-UID`) traceable to source CSV row indexes.
4. **Verification & Anti-Hallucination**: Verification Agent challenges unsupported claims, flags contradictions, and requires human analyst sign-off before closure.
5. **SOC-Style Dashboard**: Dark navy and slate interface with real-time health metrics, alert filtering, model training workflows, SHAP explainability charts, and PDF/JSON export.

---

## Technology Stack

- **Native Desktop GUI**: Python 3.12, PySide6 (Qt for Python), Custom `QPainter` canvas visualizations, asynchronous background worker threads (`QRunnable`/`QThreadPool`)
- **Frontend (Legacy Web)**: React 18, Vite, TypeScript, Tailwind CSS, Lucide Icons
- **Backend**: Python 3.12, FastAPI, Pydantic v2, SQLAlchemy 2
- **Database**: SQLite (ACID-compliant relational storage)
- **Machine Learning & XAI**: Scikit-learn, Pandas, NumPy, SHAP
- **Generative AI**: Google Gemini API via unified provider interface with deterministic local fallback
- **Report Generation**: ReportLab PDF and structured JSON
- **Testing**: Pytest, HTTPX

---

## Running the Native Desktop Application (Cross-Platform)

The desktop application runs natively across macOS, Linux, and Windows without browsers, HTML, or WebEngine, providing direct in-process access to the SQLite database, scikit-learn models, SHAP explainability, 7 investigation agents, and ReportLab PDF generator.

### On macOS / Linux:
```bash
./scripts/run_desktop.sh
```
Or directly via Python:
```bash
PYTHONPATH=.:backend backend/.venv/bin/python3 desktop/main.py
```

### On Windows 10 / Windows 11:
```bat
scripts\run_desktop.bat
```
Or in PowerShell:
```powershell
$env:PYTHONPATH=".;backend"
backend\.venv\Scripts\python.exe desktop\main.py
```

---

## Directory Structure

```text
Multi Agent Project/
├── backend/
│   ├── app/
│   │   ├── api/v1/endpoints/   # REST API route handlers
│   │   ├── core/               # Configuration and environment settings
│   │   ├── database/           # SQLite session, engine, and init
│   │   ├── models/             # SQLAlchemy ORM entities
│   │   ├── schemas/            # Pydantic v2 validation models
│   │   ├── agents/             # 7 specialized investigation agents
│   │   ├── detection/          # ML preprocessing, training, and inference
│   │   ├── datasets/           # CSV validation and chunked ingestion
│   │   ├── investigation/      # Orchestrator and evidence registry
│   │   └── reporting/          # Incident reporting and PDF generation
│   ├── tests/                  # Pytest test suite
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── components/         # SOC navigation, badges, and cards
│   │   ├── pages/              # 8 SOC pages
│   │   ├── services/           # Typed API service
│   │   └── types/              # Domain interfaces
├── data/
│   ├── samples/                # Bundled synthetic demonstration datasets
│   └── uploads/                # Uploaded network capture CSV files
├── artifacts/
│   ├── models/                 # Serialized model weights & preprocessors
│   └── reports/                # Generated JSON and PDF incident reports
├── scripts/                    # Convenience launch scripts
├── .env.example                # Environment variables template
└── README.md
```

---

## Getting Started

### 1. Prerequisites
- macOS (Apple Silicon M1/M2/M3) or Linux / Windows
- Python 3.12+
- Node.js v18+ and npm

### 2. Backend Setup
```bash
# 1. Create and activate virtual environment
python3.12 -m venv backend/.venv
source backend/.venv/bin/activate

# 2. Install dependencies
pip install -r backend/requirements.txt

# 3. Configure environment
cp .env.example .env

# 4. Run tests
./scripts/run_tests.sh

# 5. Launch backend server
./scripts/run_backend.sh
# -> API running at http://127.0.0.1:8000
# -> Interactive Swagger docs at http://127.0.0.1:8000/docs
```

### 3. Frontend Setup
```bash
cd frontend
npm install
npm run build
npm run dev
# -> SOC Dashboard running at http://localhost:5173
```

---

## Milestones Progress

- [x] **Milestone 1**: Project architecture, monorepo setup, SQLite database engine, FastAPI health endpoint, React + Tailwind SOC dark UI, and automated tests.
- [x] **Milestone 2**: Dataset upload, chunked CSV validation, preview statistics, and sample data generator.
- [ ] **Milestone 3**: Baseline ML pipeline (Random Forest / Logistic Regression), training, held-out evaluation, and versioning.
- [ ] **Milestone 4**: Evidence registry, alert generation, and investigation entities.
- [ ] **Milestone 5**: 7 specialized agents, orchestration pipeline, verification engine, and Gemini fallback.
- [ ] **Milestone 6**: Investigation workspace UI, SHAP explainability charts, timeline views, and PDF report export.
- [ ] **Milestone 7**: Comprehensive automated test suite, error hardening, and end-to-end integration validation.
- [ ] **Milestone 8**: Final documentation, demonstration guide, and Docker Compose deployment.
