package com.osint.aggregator.exception;

public class ApiRateLimitException extends RuntimeException{

    public ApiRateLimitException(String message) {
        super(message);
    }

}
