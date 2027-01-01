# THIQA detection engine (baseline v0)

    pip install -r requirements.txt
    sh get_data.sh
    python train_synth.py      # SUBMISSION model: synthetic data only
    # train.py data is a research baseline on public real messages: do not submit its model
    python test_engine.py
    uvicorn api:app --port 8000 # docs at http://localhost:8000/docs

| Endpoint | Input | Output |
|---|---|---|
| POST /smishing/score | {"text": "...", "foreign_sender": false, "registered_sender": false} | action, link reasons |
| POST /correlate | [{"t": 0, "msisdn": "...", "type": "sim_swap"}] | incidents |

## Data
- Mishra & Soni SMS Phishing Dataset (Mendeley, CC BY 4.0), via a GitHub mirror
- Smishing Dataset IMC25 (CC BY 4.0): smishing only
- Arabic SMS Spam Data (GPL-3.0): Saudi spam, used as a proxy for smishing

## Limits (say these out loud)
- The public-split score is inflated: almost all positives and negatives come from different sources.
- tn_sanity.tsv is 32 invented examples. It is a smoke test. Do not train or tune on it.
- Official domain and brand lists are starter values to verify.
- No domain-age (WHOIS) check yet.
