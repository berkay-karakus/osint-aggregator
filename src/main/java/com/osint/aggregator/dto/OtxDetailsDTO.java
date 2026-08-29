package com.osint.aggregator.dto;

import com.osint.aggregator.model.enums.ApiStatus;
import lombok.Builder;
import lombok.Data;
import java.util.List;

@Data
@Builder
public class OtxDetailsDTO {
    private int pulseCount;
    private List<String> relatedTags;
    private ApiStatus apiStatus;
}