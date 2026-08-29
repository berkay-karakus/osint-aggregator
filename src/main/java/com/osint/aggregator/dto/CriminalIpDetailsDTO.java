package com.osint.aggregator.dto;

import com.osint.aggregator.model.enums.ApiStatus;
import lombok.Builder;
import lombok.Data;

@Data
@Builder
public class CriminalIpDetailsDTO {
    private boolean darkwebDetected;
    private boolean torExitNode;
    private boolean scannerActivity;
    private int inboundScore;
    private int outboundScore;
    private ApiStatus apiStatus;
}