package com.osint.aggregator.service;

import com.osint.aggregator.dto.AnalysisResultsDTO;
import com.osint.aggregator.dto.request.SearchRequestDto;
import com.osint.aggregator.exception.UnresolvableTargetException;
import com.osint.aggregator.model.document.RawApiResponse;
import com.osint.aggregator.model.entity.SearchHistory;
import com.osint.aggregator.model.enums.ApiStatus;
import com.osint.aggregator.repository.RawApiRepository;
import com.osint.aggregator.repository.SearchHistoryRepository;
import com.osint.aggregator.service.integration.AlienVaultOtxClientService;
import com.osint.aggregator.service.integration.ShodanClientService;
import com.osint.aggregator.service.integration.VirusTotalClientService;
import com.osint.aggregator.service.integration.CriminalIpClientService;
import com.osint.aggregator.service.integration.IntelligenceXClientService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;
import tools.jackson.databind.json.JsonMapper;

import java.net.InetAddress;
import java.net.URI;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;

@Service
@RequiredArgsConstructor
@Slf4j
public class ThreatIntelService {

    private final ShodanClientService shodanClient;
    private final VirusTotalClientService virusTotalClient;
    private final AlienVaultOtxClientService otxClient;
    private final CriminalIpClientService criminalIpClient;
    private final IntelligenceXClientService intelligenceXClient;

    private final SearchHistoryRepository sqlRepository;
    private final RawApiRepository mongoRepository;
    private final CorrelationEngineService correlationEngineService;
    private final JsonMapper objectMapper;

    public Mono<AnalysisResultsDTO> analyzeTarget(SearchRequestDto requestDto) {
        String rawTarget = requestDto.getTarget().trim().toLowerCase();
        String normalizedHost = extractDomain(rawTarget);

        log.info("OSINT Reaktif Analiz Hattı Tetiklendi. Orijinal Girdi: {}, Normalize Edilmiş Hedef: {}", rawTarget, normalizedHost);

        return Mono.fromCallable(() -> {
            SearchHistory searchHistory = SearchHistory.builder()
                    .target(rawTarget)
                    .totalRiskScore(0)
                    .searchDate(LocalDateTime.now())
                    .build();
            return sqlRepository.save(searchHistory);
        })
        .subscribeOn(Schedulers.boundedElastic())
        .flatMap(savedHistory -> {
            Long searchId = savedHistory.getId();

            return resolveTargetToIp(normalizedHost)
                .<AnalysisResultsDTO>flatMap(ipAddress -> {
                    log.info("Hedef doğrulandı. Çözümlenen IP: {}", ipAddress);

                    Mono<Object> shodanReq = shodanClient.fetchIpInfra(ipAddress)
                        .defaultIfEmpty(new HashMap<>())
                        .onErrorReturn(new HashMap<>())
                        .timeout(Duration.ofSeconds(10), Mono.<Object>just(new HashMap<>()));

                    Mono<Object> vtReq = virusTotalClient.fetchUrlReputation(rawTarget)
                        .onErrorReturn(new HashMap<>())
                        .defaultIfEmpty(new HashMap<>())
                        .timeout(Duration.ofSeconds(10), Mono.<Object>just(new HashMap<>()));

                    Mono<Object> otxReq = otxClient.fetchThreatIntel(rawTarget)
                        .defaultIfEmpty(new HashMap<>())
                        .onErrorReturn(new HashMap<>())
                        .timeout(Duration.ofSeconds(10), Mono.<Object>just(new HashMap<>()));

                    Mono<Object> criminalIpReq = criminalIpClient.fetchIpIntel(ipAddress)
                        .defaultIfEmpty(new HashMap<>())
                        .onErrorReturn(new HashMap<>())
                        .timeout(Duration.ofSeconds(10), Mono.<Object>just(new HashMap<>()));
                    
                    Mono<Object> intelXReq = intelligenceXClient.fetchDarkWebData(normalizedHost)
                        .defaultIfEmpty(new HashMap<>())
                        .onErrorReturn(new HashMap<>())
                        .timeout(Duration.ofSeconds(35), Mono.<Object>just(new HashMap<>()));

                        return Mono.zip(shodanReq, vtReq, otxReq, criminalIpReq, intelXReq).<AnalysisResultsDTO>flatMap(tuple -> {
                            Object shodanRaw = tuple.getT1();
                            Object vtRaw = tuple.getT2();
                            Object otxRaw = tuple.getT3();
                            Object criminalIpRaw = tuple.getT4();
                            Object intelXRaw = tuple.getT5();

                            List<RawApiResponse> docsToSave = new ArrayList<>();

                            addRawResponseIfSerializable(docsToSave, searchId, "Shodan", shodanRaw);
                            addRawResponseIfSerializable(docsToSave, searchId, "VirusTotal", vtRaw);
                            addRawResponseIfSerializable(docsToSave, searchId, "AlienVaultOtx", otxRaw);
                            addRawResponseIfSerializable(docsToSave, searchId, "CriminalIp", criminalIpRaw);
                            addRawResponseIfSerializable(docsToSave, searchId, "IntelligenceX", intelXRaw);


                            return Mono.<AnalysisResultsDTO>fromCallable(() -> {

                                if (!docsToSave.isEmpty()) {
                                    try {
                                        mongoRepository.saveAll(docsToSave);
                                    } catch (Exception e) {
                                        log.warn("MongoDB veri yazma hatası.", e);
                                    }
                                }

                                AnalysisResultsDTO enrichedResult;
                                try {
                                    enrichedResult = correlationEngineService.buildAdvancedAnalysis(rawTarget, shodanRaw, vtRaw, otxRaw, criminalIpRaw, intelXRaw);
                                } catch (Exception e) {
                                    log.error("Korelasyon Motoru (Correlation Engine) Ayrıştırma Hatası! Hedef veritabanında olmayabilir.", e);
                                    enrichedResult = AnalysisResultsDTO.builder()
                                                .target(rawTarget)
                                                .totalRiskScore(0)
                                                .status(ApiStatus.FAILED)
                                                .build();
                                }

                                savedHistory.setTotalRiskScore(enrichedResult.getTotalRiskScore());
                                sqlRepository.save(savedHistory);

                                enrichedResult.setSearchId(searchId.toString());
                                enrichedResult.setSearchTime(savedHistory.getSearchDate());

                                return enrichedResult;

                            }).subscribeOn(Schedulers.boundedElastic());
                        });
                });
        });
    }

    private void addRawResponseIfSerializable(List<RawApiResponse> docs, Long searchId, String provider, Object raw) {
        if (raw == null) {
            return;
        }
        try {
            String json = objectMapper.writeValueAsString(raw);
            docs.add(RawApiResponse.builder()
                    .searchHistoryId(searchId)
                    .provider(provider)
                    .rawData(org.bson.Document.parse(json))
                    .build());
        } catch (Exception e) {
            log.warn("{} JSON ayrıştırma hatası.", provider, e);
        }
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
            log.warn("URL ayrıştırma hatası. Orijinal input: {}", input);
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
                    log.warn("DNS çözümleme hatası. Hedef bulunamadı: {}", target);
                    return new UnresolvableTargetException("Hedef URL çözümlenemedi: " + target);
                });
    }
}