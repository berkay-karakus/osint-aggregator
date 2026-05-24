package com.osint.aggregator.service;


import com.osint.aggregator.dto.request.SearchRequestDto;
import com.osint.aggregator.dto.response.ThreatReportDto;
import com.osint.aggregator.model.document.RawApiResponse;
import com.osint.aggregator.model.entity.SearchHistory;
import com.osint.aggregator.repository.RawApiRepository;
import com.osint.aggregator.repository.SearchHistoryRepository;
import com.osint.aggregator.service.integration.ShodanClientService;
import com.osint.aggregator.service.integration.VirusTotalClientService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import reactor.core.publisher.Mono;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

@Service
@RequiredArgsConstructor
@Slf4j
public class ThreatIntelService {

    private final ShodanClientService shodanClient;
    private final VirusTotalClientService virusTotalClient;
    private final SearchHistoryRepository sqlRepository;
    private final RawApiRepository mongoRepository;

    @Transactional // rollback if mysql errors
    public ThreatReportDto analyzeTarget(SearchRequestDto requestDto) {
         String target = requestDto.getTarget();
         log.info("OSINT Analizi Başlatıldı. Hedef: {}", target);

        SearchHistory history = SearchHistory.builder()
                .target(target)
                .totalRiskScore(0) // Şimdilik 0, API'lara gidince güncellenecek
                .build();
        history = sqlRepository.save(history);
        Long searchId = history.getId();

        log.info("Kayıt açıldı. Arama ID: {}", searchId);

        Mono<Object> shodanReq = shodanClient.fetchIpInfra(target);
        Mono<Object> vtReq = virusTotalClient.fetchUrlReputation(target);

        Map<String, Object> apiResults = Mono.zip(shodanReq, vtReq).map(tuple -> {

        Object shodanData = tuple.getT1(); 

        Object vtData = tuple.getT2();

        RawApiResponse shodanDoc = RawApiResponse.builder()
            .searchHistoryId(searchId)  
            .provider("Shodan")
            .rawData(shodanData)
            .build();

        RawApiResponse vtDoc = RawApiResponse.builder()
            .searchHistoryId(searchId)
            .provider("VirusTotal")
            .rawData(vtData)
            .build();

            mongoRepository.saveAll(List.of(shodanDoc, vtDoc));
            log.info("API ham verileri MongoDB'ye kaydedildi.");

            Map<String, Object> resultsMap = new HashMap<>();
            resultsMap.put("shodan", shodanData);
            resultsMap.put("virustotal", vtData);
            
            return resultsMap;

            }).block();

            int calculatedRiskScore = calculateMockRiskScore(apiResults);

            history.setTotalRiskScore(calculatedRiskScore);
            sqlRepository.save(history);

            Map<String, Object> summary = new HashMap<>();
            summary.put("Shodan_Status", "Taraması Tamamlandı");
            summary.put("VirusTotal_Status", "Taraması Tamamlandı");
            summary.put("Action", "Tüm raw data MongoDB'de güvenle saklanıyor.");

            return ThreatReportDto.builder()
                .searchId(searchId)
                .target(target)
                .totalRiskScore(calculatedRiskScore)
                .searchDate(history.getSearchDate())
                .summaryResults(summary)
                .build();

    }

    private int calculateMockRiskScore(Map<String, Object> results) {
        log.info("Korelasyon motoru çalıştı ve risk skoru hesaplandı.");
        // İleride burada if(results.get("virustotal") == malicious) gibi mantıklar kuracağız
        return 45; // Şimdilik 100 üzerinden 45 (Orta Risk) dönelim.
    }


}
