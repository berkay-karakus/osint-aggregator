package com.osint.aggregator.dto;

import com.osint.aggregator.model.enums.ApiStatus;
import lombok.Builder;
import lombok.Data;
import java.time.LocalDateTime;

@Data
@Builder
public class AnalysisResultsDTO {

    private String searchId;
    private String target;
    private int totalRiskScore;
    private ApiStatus status;
    private LocalDateTime searchTime;

    private VirusTotalDetailsDTO virusTotalDetails;
    private ShodanDetailsDTO shodanDetails;
    private OtxDetailsDTO alienVaultDetails;
    private CriminalIpDetailsDTO criminalIpDetails;
    private IntelligenceXDetailsDTO intelligenceXDetails;

}