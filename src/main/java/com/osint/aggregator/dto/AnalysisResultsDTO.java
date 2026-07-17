package com.osint.aggregator.dto;

import lombok.Builder;
import lombok.Data;
import java.time.LocalDateTime;

@Data
@Builder
public class AnalysisResultsDTO {

    private String searchId;
    private String target;
    private int totalRiskScore;
    private String status;
    private LocalDateTime searchTime;

    private VirusTotalDetailsDTO virusTotalDetails;
    private ShodanDetailsDTO shodanDetails;

}
