# Known Limitations

- Docker is not available in the current build environment.
- External datasets and MITRE downloads may be unavailable; synthetic mode remains supported.
- Real Kafka/MySQL/Qdrant integrations are represented in Compose and adapters, while local verification uses in-process implementations.
- CICIDS models improve on the prior four-feature RandomForest baseline. The new multi-class model scores 0.3825 macro-F1; the binary detector scores 0.8440 macro-F1 and 0.8559 accuracy (attack precision 0.9291, recall 0.8486) on class-capped whole-file holdout samples. Metrics are not production-prevalence estimates.
- A separate threshold-tuning experiment achieved 94.0% validation accuracy but only 54.9% on held-out days. That threshold/model was rejected; this is evidence that validation accuracy cannot promise 95% unseen-capture accuracy.
- `brute_force` and `known_exploit` are unseen in the final training subset. Multi-class scores exclude unseen test-only classes. The holdout has also been inspected during development and is not an independent benchmark.
- The API does not yet convert canonical events into the full 78-feature CICIDS vector, so it safely declines most live/synthetic-event model predictions rather than returning misleading scores.
