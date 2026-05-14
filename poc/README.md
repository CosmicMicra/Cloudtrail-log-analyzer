# CloudTrail log analyzer IAM POC

This POC demonstrates one complete security workflow:

1. Load CloudTrail JSON events
2. Normalize into a single internal schema
3. Compute simple EMA-based baseline features
4. Score anomalies and detect privilege-escalation sequence
5. Run an investigator agent (Gemini direct or LangChain tracing)
6. Render terminal and HTML verdict outputs

## Setup

From repo root:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Set your API key in `.env`:

```bash
GEMINI_API_KEY=your_api_key
```

## Run (Gemini direct investigator)

```bash
python poc/main.py --input poc/data/synthetic_cloudtrail_events.json --out poc/output
```

## Run (LangChain tracing investigator)

```bash
export INVESTIGATOR_BACKEND=langchain
python poc/main.py --input poc/data/synthetic_cloudtrail_events.json --out poc/output
```

## Upload UI

```bash
python app.py
```

Then open [http://127.0.0.1:5000](http://127.0.0.1:5000).