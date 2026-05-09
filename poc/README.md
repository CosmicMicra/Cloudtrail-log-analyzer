# CloudTrail log analyzer IAM POC

This POC demonstrates one complete security workflow:

1. Load CloudTrail JSON events
2. Normalize into a single internal schema
3. Compute simple EMA-based baseline features (3 features)
4. Score anomalies and detect privilege-escalation sequence
5. Run a single Gemini investigator agent (with fallback)
6. Render human-readable terminal and HTML verdict outputs





