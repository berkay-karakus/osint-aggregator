package com.osint.aggregator.dto;

import lombok.Builder;
import lombok.Data;
import java.util.List;

@Data
@Builder
public class VirusTotalDetailsDTO {
    private int maliciousCount;
    private int suspiciousCount;
    private int totalEngines;
    private String scanStatus;
}
