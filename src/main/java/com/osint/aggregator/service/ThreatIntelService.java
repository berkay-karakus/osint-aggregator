package com.osint.aggregator.service;

import com.osint.aggregator.dto.AnalysisResultsDTO;
import com.osint.aggregator.dto.request.SearchRequestDto;
import com.osint.aggregator.exception.UnresolvableTargetException;
import com.osint.aggregator.model.document.RawApiResponse;
import com.osint.aggregator.model.entity.SearchHistory;
import com.osint.aggregator.repository.RawApiRepository;
import com.osint.aggregator.repository.SearchHistoryRepository;
import com.osint.aggregator.service.integration.ShodanClientService;
import com.osint.aggregator.service.integration.VirusTotalClientService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.net.InetAddress; 
import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;
import java.net.URI;

@Service
@RequiredArgsConstructor
@Slf4j
public class ThreatIntelService {

    private final ShodanClientService shodanClient;
    private final VirusTotalClientService virusTotalClient;
    private final SearchHistoryRepository sqlRepository;
    private final RawApiRepository mongoRepository;
    
    private final CorrelationEngineService correlationEngineService;

    public Mono<AnalysisResultsDTO> analyzeTarget(SearchRequestDto requestDto) {
        String rawTarget = requestDto.getTarget().trim().toLowerCase();
        
        String domainOrIpForShodan = extractDomain(rawTarget);

        log.info("OSINT Reaktif Analiz Hattı Tetiklendi. Orijinal Girdi: {}, Shodan Hedefi: {}", rawTarget, domainOrIpForShodan);

        SearchHistory history = SearchHistory.builder()
                .target(rawTarget)
                .totalRiskScore(0)
                .searchDate(LocalDateTime.now())
                .build();
        final SearchHistory savedHistory = sqlRepository.save(history);
        Long searchId = savedHistory.getId();

        // 1. DÜZELTME: .onErrorReturn ve .defaultIfEmpty zırhları sadece Shodan çağrısına (içeriye) alındı.
        // Böylece DNS'ten (resolveTargetToIp) gelen UnresolvableTargetException hatası yutulmayıp dışarı fırlatılacak.
        Mono<Object> shodanReq = resolveTargetToIp(domainOrIpForShodan)
                .flatMap(ipAddress -> {
                    log.info("Shodan entegrasyonu için çözümlenen IP adresi: {}", ipAddress);
                    return shodanClient.fetchIpInfra(ipAddress)
                            .defaultIfEmpty(new java.util.HashMap<>())
                            .onErrorReturn(new java.util.HashMap<>())
                            .timeout(java.time.Duration.ofSeconds(10), Mono.just(new java.util.HashMap<>()));
                });

       Mono<Object> vtReq = virusTotalClient.fetchUrlReputation(rawTarget)
                .defaultIfEmpty(new java.util.HashMap<>()) 
                .onErrorReturn(new java.util.HashMap<>())
                .timeout(java.time.Duration.ofSeconds(10), Mono.just(new java.util.HashMap<>()));

        return Mono.zip(shodanReq, vtReq).map(tuple -> {
            Object shodanRaw = tuple.getT1();
            Object vtRaw = tuple.getT2();

            // 2. DÜZELTME: MongoDB'ye BSON dökümanı çevirme ve yazma işlemi try-catch içine alındı.
            // Eğer istemcilerden hata Map'i dönerse ve BSON bunu işleyemezse, 500 hatası vermek yerine sessizce loglayıp analize devam edecek.
            try {
                if (shodanRaw instanceof Map && vtRaw instanceof Map) {
                    @SuppressWarnings("unchecked")
                    RawApiResponse shodanDoc = RawApiResponse.builder()
                            .searchHistoryId(searchId)
                            .provider("Shodan")
                            .rawData(new org.bson.Document((Map<String, Object>) shodanRaw))
                            .build();

                    @SuppressWarnings("unchecked")
                    RawApiResponse vtDoc = RawApiResponse.builder()
                            .searchHistoryId(searchId)
                            .provider("VirusTotal")
                            .rawData(new org.bson.Document((Map<String, Object>) vtRaw))
                            .build();

                    mongoRepository.saveAll(List.of(shodanDoc, vtDoc));
                }
            } catch (Exception e) {
                log.warn("MongoDB ham veri kayıt hatası (İşlem devam ediyor): {}", e.getMessage());
            }

            AnalysisResultsDTO enrichedResult = null;

            try {
                enrichedResult = correlationEngineService.buildAdvancedAnalysis(rawTarget, shodanRaw, vtRaw);
            } catch (Exception e) {
                log.error("Korelasyon Motoru (Correlation Engine) Ayrıştırma Hatası! Hedef veritabanında olmayabilir: {}", e.getMessage());
             enrichedResult = AnalysisResultsDTO.builder()
                            .target(rawTarget)
                            .totalRiskScore(0)
                            .status("FAILED")
                            .build();
            }

            savedHistory.setTotalRiskScore(enrichedResult.getTotalRiskScore());
            sqlRepository.save(savedHistory);

            enrichedResult.setSearchId(searchId.toString());
            enrichedResult.setSearchTime(savedHistory.getSearchDate());

            return enrichedResult;
        });
    }

    private String extractDomain(String input) {
        try {
            String uriString = input;
            if (!uriString.startsWith("https://") && !uriString.startsWith("http://")) {
                uriString = "http://" + uriString;
            }

            URI uri = new URI(uriString);
            String host = uri.getHost();
            return (host == null) ? input : host;
        } catch (Exception e) {
            log.warn ("URL ayrıştırma hatası. Orijinal input: {}", input);
            return input;
        }
    }

    private Mono<String> resolveTargetToIp(String target) {
        if (target.matches("^([0-9]{1,3}\\.){3}[0-9]{1,3}$")) {
            return Mono.just(target);
        }

        return Mono.fromCallable(() -> InetAddress.getByName(target).getHostAddress())
                .subscribeOn(Schedulers.boundedElastic()) 
                .onErrorMap(e -> {
                    log.warn("DNS çözümleme hatası. Hedef bulunamadı: {} ", target);
                    return new UnresolvableTargetException("Hedef URL çözümlenemedi: " + target);
                });
    }
}