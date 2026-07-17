package com.osint.aggregator.dto.response;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;
import java.util.Map;

@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class ThreatReportDto {
    private Long searchId;
    private String target;
    private Integer totalRiskScore;
    private LocalDateTime searchDate;
    private String status;
    
    private Map<String, Object> summaryResults; 
}