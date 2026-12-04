# Ensemble Scoring

The risk score combines detector evidence: `weighted average + independent-layer agreement bonus + intel multiplier + asset criticality multiplier`, capped at 100.

Severity bands are `LOW`, `MEDIUM`, `HIGH`, and `CRITICAL` according to `config/scoring.yaml`.
