package com.aegismesh.backend.alert;

/**
 * Severity is derived by the backend, not by the ML model. The model emits a
 * calibrated attack probability and a routed attack family; this service maps
 * those onto an operational severity using the documented thresholds below.
 */
public enum Severity {
    CRITICAL,
    HIGH,
    MEDIUM,
    LOW;

    /**
     * Documented severity rules (confidence = calibrated attack_probability):
     * <ul>
     *   <li>CRITICAL: confidence &gt;= 0.90</li>
     *   <li>HIGH:     confidence &gt;= 0.75</li>
     *   <li>MEDIUM:   confidence &gt;= 0.50</li>
     *   <li>LOW:      confidence &lt;  0.50 (e.g. threshold-override alerts)</li>
     * </ul>
     */
    public static Severity fromConfidence(double confidence) {
        if (confidence >= 0.90) {
            return CRITICAL;
        }
        if (confidence >= 0.75) {
            return HIGH;
        }
        if (confidence >= 0.50) {
            return MEDIUM;
        }
        return LOW;
    }
}
