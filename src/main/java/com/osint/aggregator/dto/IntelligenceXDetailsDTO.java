package com.osint.aggregator.dto;

import com.osint.aggregator.model.enums.ApiStatus;
import lombok.Builder;
import lombok.Data;

import java.util.List;
import java.util.Set;

@Data
@Builder
public class IntelligenceXDetailsDTO {

    private int totalRecordsFound;
    private int darknetMentions; // darknet.tor or darknet.i2p
    private int leakMentions;    // leaks.public, leaks.private, etc.
    private int pasteMentions;   // Count of records in "pastes"
    private Set<String> uniqueBuckets; 
    private List<String> sampleRecordTitles; // A few titles in order to show on the UI
    private ApiStatus apiStatus;
}
