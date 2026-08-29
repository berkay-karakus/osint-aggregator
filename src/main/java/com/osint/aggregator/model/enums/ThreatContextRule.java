package com.osint.aggregator.model.enums;

import lombok.Getter;

@Getter
public enum ThreatContextRule {

    MALICIOUS_VENDOR_BASE_SCORE(15.0),
    SUSPICIOUS_VENDOR_BASE_SCORE(5.0),

    CRITICAL_PORT_OPEN(1.5),
    DATABASE_PORT_OPEN(2.0),
    WEB_PORT_OPEN(1.0);

    private final double value;

    ThreatContextRule(double value) {
        this.value = value;
    }

}
