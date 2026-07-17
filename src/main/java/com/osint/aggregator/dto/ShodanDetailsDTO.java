package com.osint.aggregator.dto;

import lombok.Builder;
import lombok.Data;
import java.util.List;

@Data
@Builder
public class ShodanDetailsDTO {
    private List<Integer> openPorts;
    private int totalPortsFound;
    private String apiStatus;
}
