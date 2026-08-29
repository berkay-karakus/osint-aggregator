package com.osint.aggregator.dto;

import com.osint.aggregator.model.enums.ApiStatus;
import lombok.Builder;
import lombok.Data;

@Data
@Builder
public class VirusTotalDetailsDTO {
    private int maliciousCount;
    private int suspiciousCount;
    private int totalEngines;
    private ApiStatus scanStatus;
}