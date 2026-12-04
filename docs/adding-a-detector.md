# Adding a Detector

1. Create a class in `ai-service/detectors/` implementing `Detector`.
2. Implement `supports()` and `process()`.
3. Add positive and negative tests in `ai-service/tests/`.
4. Register the class with the detector directory scanner or pipeline registry.
