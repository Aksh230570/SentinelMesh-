# SentinelMesh - instructions for Claude Code

## Project
Multi-agent security operations platform. A coordinator runs specialized agents (triage, attack mapping, threat intel, vulnerability, risk and compliance, report). RAG over MITRE ATT&CK and NVD grounds every claim with citations.

## Layout
ml/, rag/, agents/, coordinator/, backend/, governance/, dashboard/, evaluation/, tests/, data/ (gitignored)

## Rules
- The shared contract is agents/schemas.py. Do not change it without asking me first.
- Never read, print, or commit .env or any API key.
- Datasets (data/raw, data/processed) and the Chroma store are gitignored. Never commit them.
- Dataset is CSE-CIC-IDS2018. My laptop has 16 GB RAM with little free, so always read CSVs in chunks, load only the columns needed, and use float32.
- Every LLM call goes through llm.py, which logs the model name, version, and timestamp.
- Save every evaluation run's output to evaluation/ with the model name and date.
- One task per branch. Run the code or tests before saying you are done.
- Explain what you changed in two or three lines.
