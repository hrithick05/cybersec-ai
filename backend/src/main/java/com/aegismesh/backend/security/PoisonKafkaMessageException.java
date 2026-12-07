package com.aegismesh.backend.security;

public class PoisonKafkaMessageException extends RuntimeException {

    public PoisonKafkaMessageException(String message, Throwable cause) {
        super(message, cause);
    }

    public PoisonKafkaMessageException(String message) {
        super(message);
    }
}
