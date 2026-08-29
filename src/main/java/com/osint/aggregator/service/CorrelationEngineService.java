package com.osint.aggregator.service;

import com.osint.aggregator.config.ThreatIntelProperties;
import com.osint.aggregator.dto.AnalysisResultsDTO;
import com.osint.aggregator.dto.CriminalIpDetailsDTO;
import com.osint.aggregator.dto.IntelligenceXDetailsDTO;
import com.osint.aggregator.dto.OtxDetailsDTO;
import com.osint.aggregator.dto.ShodanDetailsDTO;
import com.osint.aggregator.dto.VirusTotalDetailsDTO;
import com.osint.aggregator.model.enums.ApiStatus;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.time.LocalDateTime;
import java.util.*;

@Service
@RequiredArgsConstructor
@Slf4j
public class CorrelationEngineService {

    private final ThreatIntelProperties properties;
    private final JsonMapper objectMapper;

    public AnalysisResultsDTO buildAdvancedAnalysis(String target, Object shodanData, Object vtData, Object otxData, Object criminalIpData, Object intelXData) {
        VirusTotalDetailsDTO vtDetails = parseVirusTotal(vtData);
        ShodanDetailsDTO shodanDetails = parseShodan(shodanData);
        OtxDetailsDTO otxDetails = parseOtx(otxData);
        CriminalIpDetailsDTO criminalIpDetails = parseCriminalIp(criminalIpData);
        IntelligenceXDetailsDTO intelXDetails = parseIntelligenceX(intelXData);

        int finalScore = 0;

        double baseScore = calculateBaseScore(vtDetails, otxDetails, shodanDetails, criminalIpDetails, intelXDetails);
        double multiplier = calculateContextMultiplier(shodanDetails);

        if (baseScore > 0) {
            double rawFinalScore = baseScore * multiplier;

            double k = properties.getSigmoid().getKSteepness();
            double x0 = properties.getSigmoid().getX0Midpoint();

            double sigmoidDenominator = 1.0 + Math.exp(-k * (rawFinalScore - x0));
            finalScore = (int) Math.min(Math.round(100.0 / sigmoidDenominator), 100);
        }

        ApiStatus globalStatus = ApiStatus.SUCCESS;
        if (shodanDetails.getApiStatus() == ApiStatus.FAILED ||
            vtDetails.getScanStatus() == ApiStatus.FAILED ||
            otxDetails.getApiStatus() == ApiStatus.FAILED ||
            criminalIpDetails.getApiStatus() == ApiStatus.FAILED ||
            intelXDetails.getApiStatus() == ApiStatus.FAILED) {
            globalStatus = ApiStatus.PARTIAL_SUCCESS;
        }

        return AnalysisResultsDTO.builder()
                .target(target)
                .totalRiskScore(finalScore)
                .status(globalStatus)
                .searchTime(LocalDateTime.now())
                .virusTotalDetails(vtDetails)
                .shodanDetails(shodanDetails)
                .alienVaultDetails(otxDetails)
                .criminalIpDetails(criminalIpDetails)
                .intelligenceXDetails(intelXDetails)
                .build();
    }

    private double calculateBaseScore(VirusTotalDetailsDTO vt, OtxDetailsDTO otx, ShodanDetailsDTO shodan, CriminalIpDetailsDTO criminalIp, IntelligenceXDetailsDTO intelX) {
        double score = 0;
        ThreatIntelProperties.Weights weights = properties.getWeights();

        score += (vt.getMaliciousCount() * weights.getVtMalicious());
        score += (vt.getSuspiciousCount() * weights.getVtSuspicious());
        score += (otx.getPulseCount() * weights.getOtxPulse());

        if (shodan.getOpenPorts() != null) {
            for (int port : shodan.getOpenPorts()) {
                if (properties.getCriticalPorts().contains(port)) {
                    score += weights.getCriticalPortBase();
                } else if (properties.getDatabasePorts().contains(port)) {
                    score += weights.getDatabasePortBase();
                }
            }
        }

        if (criminalIp.isDarkwebDetected()) {
            score += weights.getCriminalIpDarkwebBase();
        }

        int mentionCap = weights.getMaxScoredMentionsPerCategory();

        score += (Math.min(intelX.getDarknetMentions(), mentionCap)
                * weights.getIntelligenceXDarknetMention());
        score += (Math.min(intelX.getLeakMentions(), mentionCap)
                * weights.getIntelligenceXLeakMention());
        score += (Math.min(intelX.getPasteMentions(), mentionCap)
                * weights.getIntelligenceXPasteMention());


        return score;
    }

    private double calculateContextMultiplier(ShodanDetailsDTO shodanDetails) {
        double multiplier = 1.0;
        if (shodanDetails.getOpenPorts() != null) {
            for (int port : shodanDetails.getOpenPorts()) {
                if (properties.getCriticalPorts().contains(port)) {
                    multiplier = Math.max(multiplier, 1.5);
                }
                if (properties.getDatabasePorts().contains(port)) {
                    multiplier = Math.max(multiplier, 2.0);
                }
            }
        }
        return multiplier;
    }

    
    private VirusTotalDetailsDTO parseVirusTotal(Object vtData) {
        int malicious = 0;
        int suspicious = 0;
        int total = 0;
        ApiStatus status = ApiStatus.FAILED;

        try {
            if (vtData != null) {
                JsonNode rootNode = objectMapper.convertValue(vtData, JsonNode.class);
                if (rootNode.has("error")) {
                    String errorType = rootNode.path("error").asString();
                    if ("NOT_SCANNED".equals(errorType)) {
                        // The API is okay. VT has no history of this URL
                        // Mark API status SUCCESS
                        // Leave counts at 0
                        log.info("VirusTotal Parse: URL daha önce taranmamış.");
                        status = ApiStatus.SUCCESS;
                    } else {
                        // Rate limits, auth errors, or connection issues
                        log.warn("VirusTotal Parse: API hata durumu algılandı.");
                        status = ApiStatus.FAILED;
                    }
                } else {
                    JsonNode stats = rootNode.path("data").path("attributes").path("last_analysis_stats");

                    if (!stats.isMissingNode()) {
                        malicious = stats.path("malicious").asInt(0);
                        suspicious = stats.path("suspicious").asInt(0);
                        int harmless = stats.path("harmless").asInt(0);
                        int undetected = stats.path("undetected").asInt(0);

                        total = malicious + suspicious + harmless + undetected;
                        status = ApiStatus.SUCCESS;
                    }
                }    
            }
        } catch (Exception e) {
            log.error("VirusTotal JSON Ayrıştırma Hatası.", e);
            status = ApiStatus.FAILED;
        }

        return VirusTotalDetailsDTO.builder()
                .maliciousCount(malicious)
                .suspiciousCount(suspicious)
                .totalEngines(total)
                .scanStatus(status)
                .build();
    }

    private OtxDetailsDTO parseOtx(Object otxData) {
        int pulseCount = 0;
        List<String> relatedTags = new ArrayList<>();
        ApiStatus status = ApiStatus.FAILED;

        try {
            if (otxData != null) {
                JsonNode rootNode = objectMapper.convertValue(otxData, JsonNode.class);

                if (rootNode.has("error")) {
                    String errorType = rootNode.path("error").asString();
                    if ("NOT_FOUND".equals(errorType)) {
                        log.info("OTX Parse: Hedef veritabanında yok, 0 pulse olarak kabul ediliyor.");
                        status = ApiStatus.SUCCESS; // It successfully checked, just found nothing
                    } else {
                        log.warn("OTX Parse: API Hata durumu algılandı - {}", errorType);
                        status = ApiStatus.FAILED;
                    }
                } else if (rootNode.has("pulse_info")) {
                    JsonNode pulseInfo = rootNode.path("pulse_info");
                    pulseCount = pulseInfo.path("count").asInt(0);

                    JsonNode pulses = pulseInfo.path("pulses");
                    if (pulses.isArray()) {
                        for (JsonNode pulse: pulses) {
                            JsonNode tags = pulse.path("tags");
                            if (tags.isArray()) {
                                tags.forEach(tag -> relatedTags.add(tag.asString()));
                            }
                        }
                    }
                    status = ApiStatus.SUCCESS;
                }
                
            }
        } catch (Exception e) {
            log.error("OTX JSON Ayrıştırma Hatası.", e);
            status = ApiStatus.FAILED;
        }

        return OtxDetailsDTO.builder()
                .pulseCount(pulseCount)
                .relatedTags(new ArrayList<>(new HashSet<>(relatedTags)))
                .apiStatus(status)
                .build();
    }


    private ShodanDetailsDTO parseShodan(Object shodanData) {
        List<Integer> openPorts = new ArrayList<>();
        ApiStatus status = ApiStatus.FAILED;

        try {
            if (shodanData != null) {
                JsonNode rootNode = objectMapper.convertValue(shodanData, JsonNode.class);
                JsonNode portsNode = rootNode.path("ports");

                if (portsNode.isArray()) {
                    portsNode.forEach(port -> openPorts.add(port.asInt()));
                    status = ApiStatus.SUCCESS;
                } else if (!rootNode.has("error")) {
                    status = ApiStatus.SUCCESS;
                }
            }
        } catch (Exception e) {
            log.error("Shodan JSON Ayrıştırma Hatası.", e);
            status = ApiStatus.FAILED;
        }

        return ShodanDetailsDTO.builder()
                .openPorts(openPorts)
                .totalPortsFound(openPorts.size())
                .apiStatus(status)
                .build();
    }

    private CriminalIpDetailsDTO parseCriminalIp(Object criminalIpData) {
        boolean darkweb = false;
        boolean tor = false;
        boolean scanner = false;
        int inboundScore = 0;
        int outboundScore = 0;
        ApiStatus status = ApiStatus.FAILED;

        try {
            if (criminalIpData != null) {
                JsonNode rootNode = objectMapper.convertValue(criminalIpData, JsonNode.class);

                if (rootNode.has("tags")) {
                    JsonNode tags = rootNode.path("tags");
                    darkweb = tags.path("is_darkweb").asBoolean(false);
                    tor = tags.path("is_tor").asBoolean(false);
                    scanner = tags.path("is_scanner").asBoolean(false);

                    JsonNode scoreNode = rootNode.path("score");
                    inboundScore = scoreNode.path("inbound").asInt(0);
                    outboundScore = scoreNode.path("outbound").asInt(0);

                    status = ApiStatus.SUCCESS;
                } else if (rootNode.has("error")) {
                    status = ApiStatus.FAILED;
                } else {
                    status = ApiStatus.SUCCESS;
                }

            }
        } catch (Exception e) {
            log.error("CriminalIp ayrıştırma hatası", e);
            status = ApiStatus.FAILED;
        }

        return CriminalIpDetailsDTO.builder()
                    .darkwebDetected(darkweb)
                    .torExitNode(tor)
                    .scannerActivity(scanner)
                    .inboundScore(inboundScore)
                    .outboundScore(outboundScore)
                    .apiStatus(status)
                    .build();
    }

    private IntelligenceXDetailsDTO parseIntelligenceX(Object intelXData) {
    int totalRecords = 0;
    int darknetMentions = 0;
    int leakMentions = 0;
    int pasteMentions = 0;
    Set<String> uniqueBuckets = new HashSet<>();
    List<String> sampleTitles = new ArrayList<>();
    ApiStatus status = ApiStatus.FAILED;

    try {
        if (intelXData != null) {
            JsonNode rootNode = objectMapper.convertValue(intelXData, JsonNode.class);

            if (rootNode.has("error")) {
                status = ApiStatus.FAILED;
                log.warn("IntelligenceX API hata döndürdü: {}", rootNode.path("error").asString(""));
            } else {
                JsonNode records = rootNode.path("records");

                if (records.isArray()) {
                    totalRecords = records.size();
                    for (JsonNode record : records) {
                        String bucket = record.path("bucket").asString("");
                        if (!bucket.isBlank()) {
                            uniqueBuckets.add(bucket);
                        }

                        if (bucket.startsWith("darknet")) {
                            darknetMentions++;
                        } else if (bucket.startsWith("leaks")) {
                            leakMentions++;
                        } else if (bucket.startsWith("paste")) {
                            pasteMentions++;
                        }

                        if (sampleTitles.size() < 5) {
                            String title = record.path("name").asString("");
                            if (!title.isBlank()) {
                                sampleTitles.add(title);
                            }
                        }
                    }
                }
                status = ApiStatus.SUCCESS;
            }
        }
    } catch (Exception e) {
        log.error("IntelligenceX JSON Ayrıştırma Hatası.", e);
        status = ApiStatus.FAILED;
    }

    return IntelligenceXDetailsDTO.builder()
            .totalRecordsFound(totalRecords)
            .darknetMentions(darknetMentions)
            .leakMentions(leakMentions)
            .pasteMentions(pasteMentions)
            .uniqueBuckets(uniqueBuckets)
            .sampleRecordTitles(sampleTitles)
            .apiStatus(status)
            .build();
}
}