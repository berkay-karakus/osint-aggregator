package com.osint.aggregator.service;

import com.osint.aggregator.config.ThreatIntelProperties;
import com.osint.aggregator.dto.AnalysisResultsDTO;
import com.osint.aggregator.dto.CriminalIpDetailsDTO;
import com.osint.aggregator.dto.IntelligenceXDetailsDTO;
import com.osint.aggregator.dto.OtxDetailsDTO;
import com.osint.aggregator.dto.ShodanDetailsDTO;
import com.osint.aggregator.dto.VirusTotalDetailsDTO;
import com.osint.aggregator.model.enums.ApiStatus;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class CorrelationEngineServiceTest {

    private CorrelationEngineService service;
    private ThreatIntelProperties properties;

    private static final List<String> REAL_CLEAN_SHODAN_PORTS = List.of(
            "2096", "2082", "2083", "2052", "2053", "2086",
            "2087", "2095", "80", "8880", "8080", "8443", "443"
    );

    private static final Map<String, Object> CLEAN_CRIMINAL_IP = Map.of(
            "tags", Map.of("is_darkweb", false, "is_tor", false, "is_scanner", false),
            "score", Map.of("inbound", 0, "outbound", 0)
    );

    // A "nothing found" IntelligenceX payload — used when a test needs global status SUCCESS
    // and doesn't want intelligenceXDetails to drag it down to PARTIAL_SUCCESS.
    private static final Map<String, Object> CLEAN_INTELLIGENCE_X = Map.of("records", List.of());

    @BeforeEach
    void setUp() {
        properties = new ThreatIntelProperties();
        properties.setCriticalPorts(List.of(21, 22, 23, 445, 3389));
        properties.setDatabasePorts(List.of(1433, 1521, 3306, 5432, 27017, 6379));

        ThreatIntelProperties.Weights weights = new ThreatIntelProperties.Weights();
        weights.setVtMalicious(15);
        weights.setVtSuspicious(5);
        weights.setOtxPulse(25);
        weights.setCriticalPortBase(15);
        weights.setDatabasePortBase(20);
        weights.setCriminalIpDarkwebBase(35);
        weights.setIntelligenceXDarknetMention(12);
        weights.setIntelligenceXLeakMention(20);
        weights.setIntelligenceXPasteMention(6);
        weights.setMaxScoredMentionsPerCategory(10);
        properties.setWeights(weights);

        ThreatIntelProperties.Sigmoid sigmoid = new ThreatIntelProperties.Sigmoid();
        sigmoid.setKSteepness(0.05);
        sigmoid.setX0Midpoint(75.0);
        properties.setSigmoid(sigmoid);

        JsonMapper objectMapper = JsonMapper.builder().build();
        service = new CorrelationEngineService(properties, objectMapper);
    }

    @Nested
    @DisplayName("Null and missing input handling")
    class NullInputHandling {

        @Test
        @DisplayName("all null inputs -> all FAILED, score 0, global PARTIAL_SUCCESS")
        void allNullInputs_returnsFailedStatusesAndZeroScore() {
            AnalysisResultsDTO result = service.buildAdvancedAnalysis("example.com", null, null, null, null, null);

            assertEquals(0, result.getTotalRiskScore());
            assertEquals(ApiStatus.PARTIAL_SUCCESS, result.getStatus());
            assertEquals(ApiStatus.FAILED, result.getShodanDetails().getApiStatus());
            assertEquals(ApiStatus.FAILED, result.getVirusTotalDetails().getScanStatus());
            assertEquals(ApiStatus.FAILED, result.getAlienVaultDetails().getApiStatus());
            assertEquals(ApiStatus.FAILED, result.getCriminalIpDetails().getApiStatus());
            assertEquals(ApiStatus.FAILED, result.getIntelligenceXDetails().getApiStatus());
        }
    }

    @Nested
    @DisplayName("Shodan parsing")
    class ShodanParsing {

        @Test
        @DisplayName("real clean document: string ports convert to ints, all non-critical")
        void realCleanShodanDocument_parsesStringPortsCorrectly() {
            Map<String, Object> shodanData = Map.of("ports", REAL_CLEAN_SHODAN_PORTS);

            AnalysisResultsDTO result = service.buildAdvancedAnalysis("example.com", shodanData, null, null, null, null);

            ShodanDetailsDTO shodan = result.getShodanDetails();
            assertEquals(ApiStatus.SUCCESS, shodan.getApiStatus());
            assertEquals(13, shodan.getTotalPortsFound());
            assertTrue(shodan.getOpenPorts().contains(443));
            assertTrue(shodan.getOpenPorts().contains(80));
            assertFalse(shodan.getOpenPorts().contains(22));
            assertFalse(shodan.getOpenPorts().contains(3306));
            assertEquals(0, result.getTotalRiskScore());
        }

        @Test
        @DisplayName("single critical port (22) -> exact score matches real config math")
        void criticalPortOpen_producesExactExpectedScore() {
            Map<String, Object> shodanData = Map.of("ports", List.of("22"));

            AnalysisResultsDTO result = service.buildAdvancedAnalysis("example.com", shodanData, null, null, null, null);

            assertEquals(7, result.getTotalRiskScore());
        }

        @Test
        @DisplayName("single database port (3306) -> exact score, higher than critical-only")
        void databasePortOpen_producesExactExpectedScore() {
            Map<String, Object> shodanData = Map.of("ports", List.of("3306"));

            AnalysisResultsDTO result = service.buildAdvancedAnalysis("example.com", shodanData, null, null, null, null);

            assertEquals(15, result.getTotalRiskScore());
        }

        @Test
        @DisplayName("both critical and database ports open -> base scores add, multiplier caps at 2.0")
        void bothPortTypesOpen_producesExactExpectedScore() {
            Map<String, Object> shodanData = Map.of("ports", List.of("22", "3306"));

            AnalysisResultsDTO result = service.buildAdvancedAnalysis("example.com", shodanData, null, null, null, null);

            assertEquals(44, result.getTotalRiskScore());
        }

        @Test
        @DisplayName("'error' key present -> status FAILED, empty ports")
        void errorKeyPresent_returnsFailedStatus() {
            Map<String, Object> shodanData = Map.of("error", "No information available");

            AnalysisResultsDTO result = service.buildAdvancedAnalysis("example.com", shodanData, null, null, null, null);

            assertEquals(ApiStatus.FAILED, result.getShodanDetails().getApiStatus());
            assertTrue(result.getShodanDetails().getOpenPorts().isEmpty());
        }

        @Test
        @DisplayName("ports field absent, no error key -> status SUCCESS with empty ports")
        void noPortsNoError_returnsSuccessWithEmptyPorts() {
            Map<String, Object> shodanData = Map.of("ip", "1.2.3.4");

            AnalysisResultsDTO result = service.buildAdvancedAnalysis("example.com", shodanData, null, null, null, null);

            assertEquals(ApiStatus.SUCCESS, result.getShodanDetails().getApiStatus());
            assertTrue(result.getShodanDetails().getOpenPorts().isEmpty());
        }
    }

    @Nested
    @DisplayName("VirusTotal parsing")
    class VirusTotalParsing {

        @Test
        @DisplayName("real clean document: string stats parse correctly, total = 91")
        void realCleanVtDocument_parsesStringStatsCorrectly() {
            Map<String, Object> vtData = Map.of(
                    "data", Map.of(
                            "attributes", Map.of(
                                    "last_analysis_stats", Map.of(
                                            "malicious", "0",
                                            "suspicious", "0",
                                            "harmless", "56",
                                            "undetected", "35"
                                    )
                            )
                    )
            );

            AnalysisResultsDTO result = service.buildAdvancedAnalysis("esrahelvaci.com", null, vtData, null, null, null);

            VirusTotalDetailsDTO vt = result.getVirusTotalDetails();
            assertEquals(ApiStatus.SUCCESS, vt.getScanStatus());
            assertEquals(0, vt.getMaliciousCount());
            assertEquals(0, vt.getSuspiciousCount());
            assertEquals(91, vt.getTotalEngines());
            assertEquals(0, result.getTotalRiskScore());
        }

        @Test
        @DisplayName("malicious+suspicious present -> exact score matches real config math")
        void maliciousCountPresent_producesExactExpectedScore() {
            Map<String, Object> vtData = Map.of(
                    "data", Map.of(
                            "attributes", Map.of(
                                    "last_analysis_stats", Map.of(
                                            "malicious", "5",
                                            "suspicious", "2",
                                            "harmless", "60",
                                            "undetected", "24"
                                    )
                            )
                    )
            );

            AnalysisResultsDTO result = service.buildAdvancedAnalysis("bad-domain.com", null, vtData, null, null, null);

            assertEquals(5, result.getVirusTotalDetails().getMaliciousCount());
            assertEquals(62, result.getTotalRiskScore());
        }

        @Test
        @DisplayName("last_analysis_stats missing entirely -> status stays FAILED")
        void missingAnalysisStats_staysFailedStatus() {
            Map<String, Object> vtData = Map.of(
                    "data", Map.of("attributes", Map.of("categories", Map.of()))
            );

            AnalysisResultsDTO result = service.buildAdvancedAnalysis("example.com", null, vtData, null, null, null);

            assertEquals(ApiStatus.FAILED, result.getVirusTotalDetails().getScanStatus());
            assertEquals(0, result.getVirusTotalDetails().getTotalEngines());
        }

        @Test
        @DisplayName("data node missing entirely -> status FAILED, no exception")
        void dataNodeMissing_staysFailedNoException() {
            Map<String, Object> vtData = Map.of("error", "Quota exceeded");

            assertDoesNotThrow(() -> {
                AnalysisResultsDTO result = service.buildAdvancedAnalysis("example.com", null, vtData, null, null, null);
                assertEquals(ApiStatus.FAILED, result.getVirusTotalDetails().getScanStatus());
            });
        }
    }

    @Nested
    @DisplayName("AlienVault OTX parsing")
    class OtxParsing {

        @Test
        @DisplayName("real clean document: zero pulses, empty tags")
        void realCleanOtxDocument_parsesZeroPulseScenario() {
            Map<String, Object> otxData = Map.of(
                    "pulse_info", Map.of(
                            "count", "0",
                            "pulses", List.of()
                    )
            );

            AnalysisResultsDTO result = service.buildAdvancedAnalysis("esrahelvaci.com", null, null, otxData, null, null);

            OtxDetailsDTO otx = result.getAlienVaultDetails();
            assertEquals(ApiStatus.SUCCESS, otx.getApiStatus());
            assertEquals(0, otx.getPulseCount());
            assertTrue(otx.getRelatedTags().isEmpty());
            assertEquals(0, result.getTotalRiskScore());
        }

        @Test
        @DisplayName("pulses with tags present -> tags deduplicated, exact score matches real config math")
        void pulsesWithTags_producesExactExpectedScore() {
            Map<String, Object> otxData = Map.of(
                    "pulse_info", Map.of(
                            "count", "2",
                            "pulses", List.of(
                                    Map.of("tags", List.of("malware", "botnet")),
                                    Map.of("tags", List.of("malware", "phishing"))
                            )
                    )
            );

            AnalysisResultsDTO result = service.buildAdvancedAnalysis("bad-domain.com", null, null, otxData, null, null);

            OtxDetailsDTO otx = result.getAlienVaultDetails();
            assertEquals(2, otx.getPulseCount());
            assertEquals(3, otx.getRelatedTags().size());
            assertTrue(otx.getRelatedTags().containsAll(List.of("malware", "botnet", "phishing")));
            assertEquals(22, result.getTotalRiskScore());
        }

        @Test
        @DisplayName("'error' key present -> status FAILED")
        void errorKeyPresent_returnsFailedStatus() {
            Map<String, Object> otxData = Map.of("error", "Indicator not found");

            AnalysisResultsDTO result = service.buildAdvancedAnalysis("example.com", null, null, otxData, null, null);

            assertEquals(ApiStatus.FAILED, result.getAlienVaultDetails().getApiStatus());
        }
    }

    @Nested
    @DisplayName("Criminal IP parsing")
    class CriminalIpParsing {

        @Test
        @DisplayName("clean document: no darkweb/tor/scanner flags -> status SUCCESS, score unaffected")
        void cleanDocument_parsesSuccessfully() {
            AnalysisResultsDTO result = service.buildAdvancedAnalysis(
                    "example.com", null, null, null, CLEAN_CRIMINAL_IP, null);

            CriminalIpDetailsDTO criminalIp = result.getCriminalIpDetails();
            assertEquals(ApiStatus.SUCCESS, criminalIp.getApiStatus());
            assertFalse(criminalIp.isDarkwebDetected());
            assertFalse(criminalIp.isTorExitNode());
            assertFalse(criminalIp.isScannerActivity());
            assertEquals(0, result.getTotalRiskScore());
        }

        @Test
        @DisplayName("is_darkweb true, no other signal -> exact score matches real config math")
        void darkwebDetected_producesExactExpectedScore() {
            Map<String, Object> criminalIpData = Map.of(
                    "tags", Map.of("is_darkweb", true, "is_tor", false, "is_scanner", false),
                    "score", Map.of("inbound", 0, "outbound", 0)
            );

            AnalysisResultsDTO result = service.buildAdvancedAnalysis(
                    "bad-domain.com", null, null, null, criminalIpData, null);

            // baseScore = criminalIpDarkwebBase(35); multiplier = 1.0; raw = 35
            // denom = 1 + e^(-0.05 * (35 - 75)) ≈ 8.389; score = round(100/8.389) = 12
            assertTrue(result.getCriminalIpDetails().isDarkwebDetected());
            assertEquals(12, result.getTotalRiskScore());
        }

        @Test
        @DisplayName("darkweb + critical port combined -> base scores add, exact score matches real config math")
        void darkwebPlusCriticalPort_combinedExactScore() {
            Map<String, Object> shodanData = Map.of("ports", List.of("22"));
            Map<String, Object> criminalIpData = Map.of(
                    "tags", Map.of("is_darkweb", true, "is_tor", false, "is_scanner", false),
                    "score", Map.of("inbound", 0, "outbound", 0)
            );

            AnalysisResultsDTO result = service.buildAdvancedAnalysis(
                    "bad-domain.com", shodanData, null, null, criminalIpData, null);

            // baseScore = 15+35 = 50; multiplier = 1.5; raw = 75
            // denom = 1 + e^0 = 2; score = round(100/2) = 50
            assertEquals(50, result.getTotalRiskScore());
        }

        @Test
        @DisplayName("tor and scanner flags captured but do not affect score")
        void torAndScannerFlags_capturedButDoNotAffectScore() {
            Map<String, Object> criminalIpData = Map.of(
                    "tags", Map.of("is_darkweb", false, "is_tor", true, "is_scanner", true),
                    "score", Map.of("inbound", 3, "outbound", 1)
            );

            AnalysisResultsDTO result = service.buildAdvancedAnalysis(
                    "example.com", null, null, null, criminalIpData, null);

            CriminalIpDetailsDTO criminalIp = result.getCriminalIpDetails();
            assertTrue(criminalIp.isTorExitNode());
            assertTrue(criminalIp.isScannerActivity());
            assertFalse(criminalIp.isDarkwebDetected());
            assertEquals(3, criminalIp.getInboundScore());
            assertEquals(1, criminalIp.getOutboundScore());
            assertEquals(0, result.getTotalRiskScore());
        }

        @Test
        @DisplayName("'error' key present -> status FAILED")
        void errorKeyPresent_returnsFailedStatus() {
            Map<String, Object> criminalIpData = Map.of("error", "IP not found");

            AnalysisResultsDTO result = service.buildAdvancedAnalysis(
                    "example.com", null, null, null, criminalIpData, null);

            assertEquals(ApiStatus.FAILED, result.getCriminalIpDetails().getApiStatus());
        }
    }

    @Nested
    @DisplayName("IntelligenceX parsing")
    class IntelligenceXParsing {

        private Map<String, Object> record(String bucket, String name) {
            return Map.of("bucket", bucket, "name", name);
        }

        @Test
        @DisplayName("clean document: empty records array -> status SUCCESS, all counts 0")
        void cleanDocument_parsesSuccessfully() {
            AnalysisResultsDTO result = service.buildAdvancedAnalysis(
                    "example.com", null, null, null, null, CLEAN_INTELLIGENCE_X);

            IntelligenceXDetailsDTO intelX = result.getIntelligenceXDetails();
            assertEquals(ApiStatus.SUCCESS, intelX.getApiStatus());
            assertEquals(0, intelX.getTotalRecordsFound());
            assertEquals(0, intelX.getDarknetMentions());
            assertEquals(0, intelX.getLeakMentions());
            assertEquals(0, intelX.getPasteMentions());
            assertEquals(0, result.getTotalRiskScore());
        }

        @Test
        @DisplayName("single darknet mention -> exact score matches real config math")
        void singleDarknetMention_producesExactExpectedScore() {
            Map<String, Object> intelXData = Map.of(
                    "records", List.of(record("darknet.tor", "leak1.txt"))
            );

            AnalysisResultsDTO result = service.buildAdvancedAnalysis(
                    "bad-domain.com", null, null, null, null, intelXData);

            // baseScore = 1 * darknetMention(12) = 12; multiplier = 1.0; raw = 12
            // denom = 1 + e^(-0.05 * (12 - 75)) ≈ 24.336; score = round(100/24.336) = 4
            assertEquals(1, result.getIntelligenceXDetails().getDarknetMentions());
            assertEquals(4, result.getTotalRiskScore());
        }

        @Test
        @DisplayName("single leak mention -> exact score matches real config math")
        void singleLeakMention_producesExactExpectedScore() {
            Map<String, Object> intelXData = Map.of(
                    "records", List.of(record("leaks.public", "breach.txt"))
            );

            AnalysisResultsDTO result = service.buildAdvancedAnalysis(
                    "bad-domain.com", null, null, null, null, intelXData);

            // baseScore = 1 * leakMention(20) = 20; raw = 20
            // denom = 1 + e^(-0.05 * (20 - 75)) ≈ 16.642; score = round(100/16.642) = 6
            assertEquals(1, result.getIntelligenceXDetails().getLeakMentions());
            assertEquals(6, result.getTotalRiskScore());
        }

        @Test
        @DisplayName("single paste mention -> exact score matches real config math")
        void singlePasteMention_producesExactExpectedScore() {
            Map<String, Object> intelXData = Map.of(
                    "records", List.of(record("pastes", "dump.txt"))
            );

            AnalysisResultsDTO result = service.buildAdvancedAnalysis(
                    "bad-domain.com", null, null, null, null, intelXData);

            // baseScore = 1 * pasteMention(6) = 6; raw = 6
            // denom = 1 + e^(-0.05 * (6 - 75)) ≈ 32.507; score = round(100/32.507) = 3
            assertEquals(1, result.getIntelligenceXDetails().getPasteMentions());
            assertEquals(3, result.getTotalRiskScore());
        }

        @Test
        @DisplayName("mention count exceeding cap -> scoring plateaus at capped value, proving the cap works")
        void mentionCountExceedingCap_scoringIsCapped() {
            List<Map<String, Object>> records = new ArrayList<>();
            for (int i = 0; i < 20; i++) {
                records.add(record("darknet.tor", "file" + i + ".txt"));
            }
            Map<String, Object> intelXData = Map.of("records", records);

            AnalysisResultsDTO result = service.buildAdvancedAnalysis(
                    "very-bad.com", null, null, null, null, intelXData);

            // Raw count is 20, but scoring caps at maxScoredMentionsPerCategory(10):
            // baseScore = min(20, 10) * 12 = 120; raw = 120
            // denom = 1 + e^(-0.05 * (120 - 75)) ≈ 1.1054; score = round(100/1.1054) = 90
            // (Without the cap, 20 * 12 = 240 would produce a score of 100 instead —
            //  this test would fail with 100 if the cap were ever removed, catching that regression.)
            assertEquals(20, result.getIntelligenceXDetails().getDarknetMentions());
            assertEquals(90, result.getTotalRiskScore());
        }

        @Test
        @DisplayName("combined darknet+leak+paste mentions -> exact score matches real config math")
        void combinedMentions_producesExactExpectedScore() {
            List<Map<String, Object>> records = new ArrayList<>();
            records.add(record("darknet.tor", "d1.txt"));
            records.add(record("darknet.i2p", "d2.txt"));
            records.add(record("leaks.public", "l1.txt"));
            records.add(record("pastes", "p1.txt"));
            records.add(record("pastes", "p2.txt"));
            records.add(record("pastes", "p3.txt"));
            Map<String, Object> intelXData = Map.of("records", records);

            AnalysisResultsDTO result = service.buildAdvancedAnalysis(
                    "bad-domain.com", null, null, null, null, intelXData);

            // baseScore = 2*12 + 1*20 + 3*6 = 24 + 20 + 18 = 62; raw = 62
            // denom = 1 + e^(-0.05 * (62 - 75)) ≈ 2.9155; score = round(100/2.9155) = 34
            assertEquals(2, result.getIntelligenceXDetails().getDarknetMentions());
            assertEquals(1, result.getIntelligenceXDetails().getLeakMentions());
            assertEquals(3, result.getIntelligenceXDetails().getPasteMentions());
            assertEquals(34, result.getTotalRiskScore());
        }

        @Test
        @DisplayName("uniqueBuckets and sampleRecordTitles populated correctly (non-scoring fields)")
        void uniqueBucketsAndSampleTitles_populatedCorrectly() {
            Map<String, Object> intelXData = Map.of(
                    "records", List.of(
                            record("darknet.tor", "alpha.txt"),
                            record("leaks.public", "beta.txt"),
                            record("darknet.tor", "gamma.txt")
                    )
            );

            AnalysisResultsDTO result = service.buildAdvancedAnalysis(
                    "example.com", null, null, null, null, intelXData);

            IntelligenceXDetailsDTO intelX = result.getIntelligenceXDetails();
            assertEquals(3, intelX.getTotalRecordsFound());
            assertEquals(2, intelX.getUniqueBuckets().size()); // "darknet.tor" deduplicated
            assertTrue(intelX.getUniqueBuckets().containsAll(List.of("darknet.tor", "leaks.public")));
            assertEquals(3, intelX.getSampleRecordTitles().size());
            assertTrue(intelX.getSampleRecordTitles().containsAll(List.of("alpha.txt", "beta.txt", "gamma.txt")));
        }

        @Test
        @DisplayName("'error' key present alongside an empty records array -> status FAILED, not SUCCESS")
        void errorPresentWithEmptyRecords_returnsFailedNotSuccess() {
            // Regression test for the error-check-ordering fix: an "error" key must take priority
            // over an incidentally-array-shaped "records" field, even if records happens to be present.
            Map<String, Object> intelXData = Map.of(
                    "records", List.of(),
                    "error", "PAYMENT_REQUIRED"
            );

            AnalysisResultsDTO result = service.buildAdvancedAnalysis(
                    "example.com", null, null, null, null, intelXData);

            assertEquals(ApiStatus.FAILED, result.getIntelligenceXDetails().getApiStatus());
        }

        @Test
        @DisplayName("'error' key present, no records field -> status FAILED")
        void errorKeyPresentAlone_returnsFailedStatus() {
            Map<String, Object> intelXData = Map.of("error", "UNAUTHORIZED");

            AnalysisResultsDTO result = service.buildAdvancedAnalysis(
                    "example.com", null, null, null, null, intelXData);

            assertEquals(ApiStatus.FAILED, result.getIntelligenceXDetails().getApiStatus());
        }
    }

    @Nested
    @DisplayName("Scoring math and status aggregation")
    class ScoringMath {

        @Test
        @DisplayName("zero signal across all sources -> score is exactly 0, sigmoid skipped")
        void zeroSignal_scoreIsZero() {
            Map<String, Object> allClean = Map.of("ports", List.of());

            AnalysisResultsDTO result = service.buildAdvancedAnalysis(
                    "clean.com", allClean,
                    Map.of("data", Map.of("attributes", Map.of("last_analysis_stats",
                            Map.of("malicious", "0", "suspicious", "0", "harmless", "50", "undetected", "10")))),
                    Map.of("pulse_info", Map.of("count", "0", "pulses", List.of())),
                    CLEAN_CRIMINAL_IP,
                    CLEAN_INTELLIGENCE_X
            );

            assertEquals(0, result.getTotalRiskScore());
            assertEquals(ApiStatus.SUCCESS, result.getStatus());
        }

        @Test
        @DisplayName("extremely high combined signal -> score clamps at 100, never exceeds")
        void extremelyHighSignal_clampsAt100() {
            Map<String, Object> vtData = Map.of(
                    "data", Map.of("attributes", Map.of("last_analysis_stats",
                            Map.of("malicious", "80", "suspicious", "10", "harmless", "5", "undetected", "5")))
            );
            Map<String, Object> shodanData = Map.of("ports", List.of("22", "3306", "3389", "5432"));

            AnalysisResultsDTO result = service.buildAdvancedAnalysis(
                    "very-bad.com", shodanData, vtData, null, null, null);

            assertEquals(100, result.getTotalRiskScore());
        }

        @Test
        @DisplayName("score is never negative regardless of input")
        void scoreNeverNegative() {
            AnalysisResultsDTO result = service.buildAdvancedAnalysis("example.com", null, null, null, null, null);

            assertTrue(result.getTotalRiskScore() >= 0);
        }

        @Test
        @DisplayName("all sources succeed -> global status SUCCESS")
        void allSourcesSucceed_globalStatusSuccess() {
            AnalysisResultsDTO result = service.buildAdvancedAnalysis(
                    "example.com",
                    Map.of("ports", List.of()),
                    Map.of("data", Map.of("attributes", Map.of("last_analysis_stats",
                            Map.of("malicious", "0", "suspicious", "0", "harmless", "50", "undetected", "10")))),
                    Map.of("pulse_info", Map.of("count", "0", "pulses", List.of())),
                    CLEAN_CRIMINAL_IP,
                    CLEAN_INTELLIGENCE_X
            );

            assertEquals(ApiStatus.SUCCESS, result.getStatus());
        }

        @Test
        @DisplayName("exactly one source fails -> global status PARTIAL_SUCCESS")
        void oneSourceFails_globalStatusPartialSuccess() {
            AnalysisResultsDTO result = service.buildAdvancedAnalysis(
                    "example.com",
                    Map.of("ports", List.of()),
                    Map.of("error", "quota exceeded"), // VT fails
                    Map.of("pulse_info", Map.of("count", "0", "pulses", List.of())),
                    CLEAN_CRIMINAL_IP,
                    CLEAN_INTELLIGENCE_X
            );

            assertEquals(ApiStatus.PARTIAL_SUCCESS, result.getStatus());
        }

        @Test
        @DisplayName("multiple sources fail -> global status still PARTIAL_SUCCESS, not a separate state")
        void multipleSourcesFail_stillPartialSuccess() {
            AnalysisResultsDTO result = service.buildAdvancedAnalysis(
                    "example.com",
                    Map.of("error", "no data"),  // Shodan fails
                    Map.of("error", "quota"),    // VT fails
                    Map.of("pulse_info", Map.of("count", "0", "pulses", List.of())),
                    CLEAN_CRIMINAL_IP,
                    CLEAN_INTELLIGENCE_X
            );

            assertEquals(ApiStatus.PARTIAL_SUCCESS, result.getStatus());
        }
    }

    @Nested
    @DisplayName("Malformed input does not throw")
    class MalformedInputHandling {

        static class ThrowingPayload {
            public String getValue() {
                throw new RuntimeException("Simulated serialization failure");
            }
        }

        @Test
        @DisplayName("Shodan payload that fails to serialize -> caught, status FAILED, no exception propagates")
        void shodanUnserializablePayload_doesNotThrow() {
            assertDoesNotThrow(() -> {
                AnalysisResultsDTO result = service.buildAdvancedAnalysis(
                        "example.com", new ThrowingPayload(), null, null, null, null);
                assertEquals(ApiStatus.FAILED, result.getShodanDetails().getApiStatus());
            });
        }

        @Test
        @DisplayName("VirusTotal payload that fails to serialize -> caught, status FAILED, no exception propagates")
        void vtUnserializablePayload_doesNotThrow() {
            assertDoesNotThrow(() -> {
                AnalysisResultsDTO result = service.buildAdvancedAnalysis(
                        "example.com", null, new ThrowingPayload(), null, null, null);
                assertEquals(ApiStatus.FAILED, result.getVirusTotalDetails().getScanStatus());
            });
        }

        @Test
        @DisplayName("OTX payload that fails to serialize -> caught, status FAILED, no exception propagates")
        void otxUnserializablePayload_doesNotThrow() {
            assertDoesNotThrow(() -> {
                AnalysisResultsDTO result = service.buildAdvancedAnalysis(
                        "example.com", null, null, new ThrowingPayload(), null, null);
                assertEquals(ApiStatus.FAILED, result.getAlienVaultDetails().getApiStatus());
            });
        }

        @Test
        @DisplayName("Criminal IP payload that fails to serialize -> caught, status FAILED, no exception propagates")
        void criminalIpUnserializablePayload_doesNotThrow() {
            assertDoesNotThrow(() -> {
                AnalysisResultsDTO result = service.buildAdvancedAnalysis(
                        "example.com", null, null, null, new ThrowingPayload(), null);
                assertEquals(ApiStatus.FAILED, result.getCriminalIpDetails().getApiStatus());
            });
        }

        @Test
        @DisplayName("IntelligenceX payload that fails to serialize -> caught, status FAILED, no exception propagates")
        void intelligenceXUnserializablePayload_doesNotThrow() {
            assertDoesNotThrow(() -> {
                AnalysisResultsDTO result = service.buildAdvancedAnalysis(
                        "example.com", null, null, null, null, new ThrowingPayload());
                assertEquals(ApiStatus.FAILED, result.getIntelligenceXDetails().getApiStatus());
            });
        }
    }
}