package com.osint.aggregator.service;

import com.osint.aggregator.dto.AnalysisResultsDTO;
import com.osint.aggregator.dto.ShodanDetailsDTO;
import com.osint.aggregator.dto.VirusTotalDetailsDTO;
import com.osint.aggregator.model.enums.ThreatContextRule;

import org.springframework.stereotype.Service;
import java.time.LocalDateTime;
import java.util.*;

@Service
public class CorrelationEngineService {

    private static final List<Integer> CRITICAL_PORTS = Arrays.asList(21, 22, 23, 445, 3389);
    private static final List<Integer> DATABASE_PORTS = Arrays.asList(1433, 1521, 3306, 5432, 27017, 6379);

    // SIGMOID (S-CURVE) KALİBRASYON PARAMETRELERİ
    private static final double K_STEEPENSS = 0.05;
    private static final double X0_MIDPOINT = 75.0;

    public AnalysisResultsDTO buildAdvancedAnalysis(String target, Object shodanData, Object vtData) {
            VirusTotalDetailsDTO vtDetails = parseVirusTotal(vtData);
            ShodanDetailsDTO shodanDetails = parseShodan(shodanData);

            int finalScore = 0;
            if (vtDetails.getMaliciousCount() > 0 || vtDetails.getSuspiciousCount() > 0) {
                double baseScore = calculateBaseScore(vtDetails);
                double multiplier = calculateContextMultiplier(shodanDetails);

                double rawFinalScore = baseScore * multiplier;
                double sigmoidDenominator = 1.0 + Math.exp(-K_STEEPENSS * (rawFinalScore - X0_MIDPOINT));
                finalScore = (int) Math.min(Math.round(100.0 / sigmoidDenominator), 100);
            }
          
            String globalStatus = "SUCCESS";
            if ("FAILED".equals(shodanDetails.getApiStatus()) || "FAILED".equals(vtDetails.getScanStatus())) {
                globalStatus = "PARTIAL_SUCCESS";
            }

            return AnalysisResultsDTO.builder()
                        .target(target)
                        .totalRiskScore(finalScore)
                        .status(globalStatus)
                        .searchTime(LocalDateTime.now())
                        .virusTotalDetails(vtDetails)
                        .shodanDetails(shodanDetails)
                        .build();
    }

    private double calculateBaseScore(VirusTotalDetailsDTO vtDetails) {
        return (vtDetails.getMaliciousCount() * 15) + (vtDetails.getSuspiciousCount() * 5);
    }

    private double calculateContextMultiplier(ShodanDetailsDTO shodanDetails) {
        double multiplier = 1.0;
        if (shodanDetails.getOpenPorts() != null) {
            for (int port : shodanDetails.getOpenPorts()) {
                if (CRITICAL_PORTS.contains(port)) {
                    multiplier = Math.max(multiplier, 1.5);
                }
                if (DATABASE_PORTS.contains(port)) {
                    multiplier = Math.max(multiplier, 2.0);
                }
            }
        }
        return multiplier;
    }

    private VirusTotalDetailsDTO parseVirusTotal(Object vtData) {
        int malicious = 0;
        int suspicious = 0;
        int total= 0;
        String status = "FAILED";

        try {
            if (vtData instanceof Map) {

                @SuppressWarnings("unchecked")
                Map<String, Object> dataMap = (Map<String, Object>) ((Map<String, Object>) vtData).get("data");

                if (dataMap != null && dataMap.get("attributes") != null) {

                    @SuppressWarnings("unchecked")
                    Map<String, Object> stats = (Map<String, Object>) ((Map<String, Object>) dataMap.get("attributes")).get("last_analysis_stats"); 
                    if (stats != null) {
                        malicious = ((Number) stats.getOrDefault("malicious", 0)).intValue();
                        suspicious =  ((Number) stats.getOrDefault("suspicious", 0)).intValue();
                        int harmless = ((Number) stats.getOrDefault("harmless", 0)).intValue();
                        int undetected = ((Number) stats.getOrDefault("undetected", 0)).intValue();

                        total = malicious + suspicious + harmless + undetected;
                        status = "SUCCESS";
                    }
                }
                    
            }
        } catch (Exception e) {
            status = "FAILED";
        }
            return VirusTotalDetailsDTO.builder()
                    .maliciousCount(malicious)
                    .suspiciousCount(suspicious)
                    .totalEngines(total)
                    .scanStatus(status)
                    .build();    
    }   
    
    private ShodanDetailsDTO parseShodan(Object shodanData) {
        List<Integer> openPorts = new ArrayList<>();
        String status = "FAILED"; 
        
        try {
            if (shodanData instanceof Map) {
                @SuppressWarnings("unchecked")
                Map<String, Object> rootMap = (Map<String, Object>) shodanData;
                
                if (rootMap.get("ports") != null) {
                    @SuppressWarnings("unchecked")
                    List<Object> ports = (List<Object>) rootMap.get("ports");
                    
                    for (Object p : ports) {
                        if (p instanceof Number) {
                            openPorts.add(((Number) p).intValue());
                        }
                    }
                    
                    status = "SUCCESS";
                }
            }
        } catch (Exception e) {
        }

        return ShodanDetailsDTO.builder()
                .openPorts(openPorts)
                .totalPortsFound(openPorts.size())
                .apiStatus(status)
                .build();
    }

}