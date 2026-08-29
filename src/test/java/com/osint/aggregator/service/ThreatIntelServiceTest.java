package com.osint.aggregator.service;

import com.osint.aggregator.dto.AnalysisResultsDTO;
import com.osint.aggregator.dto.request.SearchRequestDto;
import com.osint.aggregator.model.document.RawApiResponse;
import com.osint.aggregator.model.entity.SearchHistory;
import com.osint.aggregator.model.enums.ApiStatus;
import com.osint.aggregator.repository.RawApiRepository;
import com.osint.aggregator.repository.SearchHistoryRepository;
import com.osint.aggregator.service.integration.AlienVaultOtxClientService;
import com.osint.aggregator.service.integration.CriminalIpClientService;
import com.osint.aggregator.service.integration.IntelligenceXClientService;
import com.osint.aggregator.service.integration.ShodanClientService;
import com.osint.aggregator.service.integration.VirusTotalClientService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;
import tools.jackson.databind.json.JsonMapper;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class ThreatIntelServiceTest {

    @Mock private ShodanClientService shodanClient;
    @Mock private VirusTotalClientService virusTotalClient;
    @Mock private AlienVaultOtxClientService otxClient;
    @Mock private CriminalIpClientService criminalIpClient;
    @Mock private IntelligenceXClientService intelligenceXClient;
    @Mock private SearchHistoryRepository sqlRepository;
    @Mock private RawApiRepository mongoRepository;
    @Mock private CorrelationEngineService correlationEngineService;

    private ThreatIntelService service;

    @BeforeEach
    void setUp() {
        JsonMapper objectMapper = JsonMapper.builder().build();
        service = new ThreatIntelService(
                shodanClient, virusTotalClient, otxClient, criminalIpClient, intelligenceXClient,
                sqlRepository, mongoRepository, correlationEngineService, objectMapper
        );

        lenient().when(sqlRepository.save(any(SearchHistory.class))).thenAnswer(invocation -> {
            SearchHistory sh = invocation.getArgument(0);
            if (sh.getId() == null) {
                sh.setId(42L);
            }
            return sh;
        });
    }

    private SearchRequestDto requestFor(String target) {
        return new SearchRequestDto(target);
    }

    private AnalysisResultsDTO sampleSuccessResult(String target) {
        return AnalysisResultsDTO.builder()
                .target(target)
                .totalRiskScore(7)
                .status(ApiStatus.SUCCESS)
                .build();
    }

    @Test
    @DisplayName("happy path: IP target, all sources succeed -> DTO enriched, Mongo saved with 5 docs, SQL saved twice")
    void happyPath_allSourcesSucceed() {
        String ip = "1.2.3.4";

        when(shodanClient.fetchIpInfra(ip)).thenReturn(Mono.just(Map.of("ports", List.of("22"))));
        when(virusTotalClient.fetchUrlReputation(ip)).thenReturn(Mono.just(
                Map.of("data", Map.of("attributes", Map.of("last_analysis_stats",
                        Map.of("malicious", "0", "suspicious", "0", "harmless", "10", "undetected", "5"))))));
        when(otxClient.fetchThreatIntel(ip)).thenReturn(Mono.just(
                Map.of("pulse_info", Map.of("count", "0", "pulses", List.of()))));
        when(criminalIpClient.fetchIpIntel(ip)).thenReturn(Mono.just(
                Map.of("tags", Map.of("is_darkweb", false, "is_tor", false, "is_scanner", false))));
        // IntelligenceX is called with normalizedHost, not the resolved IP — but since this test's
        // target IS already an IP string, extractDomain("1.2.3.4") also returns "1.2.3.4",
        // so stubbing against `ip` here is correct for this specific input, not a coincidence to worry about.
        when(intelligenceXClient.fetchDarkWebData(ip)).thenReturn(Mono.just(
                Map.of("records", List.of())));

        when(correlationEngineService.buildAdvancedAnalysis(eq(ip), any(), any(), any(), any(), any()))
                .thenReturn(sampleSuccessResult(ip));

        StepVerifier.create(service.analyzeTarget(requestFor(ip)))
                .assertNext(result -> {
                    assertEquals(7, result.getTotalRiskScore());
                    assertEquals("42", result.getSearchId());
                    assertNotNull(result.getSearchTime());
                })
                .verifyComplete();

        verify(sqlRepository, times(2)).save(any(SearchHistory.class));

        ArgumentCaptor<List<RawApiResponse>> mongoCaptor = ArgumentCaptor.forClass(List.class);
        verify(mongoRepository).saveAll(mongoCaptor.capture());
        assertEquals(5, mongoCaptor.getValue().size());
    }

    @Test
    @DisplayName("one source errors -> onErrorReturn falls back to empty map, analysis still completes")
    void oneSourceErrors_fallsBackToEmptyMap() {
        String ip = "5.6.7.8";

        when(shodanClient.fetchIpInfra(ip)).thenReturn(Mono.error(new RuntimeException("Shodan down")));
        when(virusTotalClient.fetchUrlReputation(ip)).thenReturn(Mono.just(Map.of("ok", true)));
        when(otxClient.fetchThreatIntel(ip)).thenReturn(Mono.just(Map.of("ok", true)));
        when(criminalIpClient.fetchIpIntel(ip)).thenReturn(Mono.just(Map.of("ok", true)));
        when(intelligenceXClient.fetchDarkWebData(ip)).thenReturn(Mono.just(Map.of("ok", true)));

        when(correlationEngineService.buildAdvancedAnalysis(eq(ip), any(), any(), any(), any(), any()))
                .thenReturn(sampleSuccessResult(ip));

        StepVerifier.create(service.analyzeTarget(requestFor(ip)))
                .assertNext(result -> assertEquals(7, result.getTotalRiskScore()))
                .verifyComplete();

        ArgumentCaptor<Object> shodanArg = ArgumentCaptor.forClass(Object.class);
        verify(correlationEngineService).buildAdvancedAnalysis(eq(ip), shodanArg.capture(), any(), any(), any(), any());
        assertTrue(((Map<?, ?>) shodanArg.getValue()).isEmpty());
    }

    @Test
    @DisplayName("CorrelationEngineService throws -> fallback FAILED result with score 0, no exception propagates")
    void correlationEngineThrows_fallsBackToFailedResult() {
        String ip = "9.9.9.9";

        when(shodanClient.fetchIpInfra(ip)).thenReturn(Mono.just(Map.of()));
        when(virusTotalClient.fetchUrlReputation(ip)).thenReturn(Mono.just(Map.of()));
        when(otxClient.fetchThreatIntel(ip)).thenReturn(Mono.just(Map.of()));
        when(criminalIpClient.fetchIpIntel(ip)).thenReturn(Mono.just(Map.of()));
        when(intelligenceXClient.fetchDarkWebData(ip)).thenReturn(Mono.just(Map.of()));

        when(correlationEngineService.buildAdvancedAnalysis(eq(ip), any(), any(), any(), any(), any()))
                .thenThrow(new RuntimeException("Correlation engine blew up"));

        StepVerifier.create(service.analyzeTarget(requestFor(ip)))
                .assertNext(result -> {
                    assertEquals(0, result.getTotalRiskScore());
                    assertEquals(ApiStatus.FAILED, result.getStatus());
                })
                .verifyComplete();
    }

    @Test
    @DisplayName("MongoDB saveAll throws -> analysis still completes successfully")
    void mongoSaveThrows_analysisStillCompletes() {
        String ip = "10.10.10.10";

        when(shodanClient.fetchIpInfra(ip)).thenReturn(Mono.just(Map.of("ports", List.of("22"))));
        when(virusTotalClient.fetchUrlReputation(ip)).thenReturn(Mono.just(Map.of("ok", true)));
        when(otxClient.fetchThreatIntel(ip)).thenReturn(Mono.just(Map.of("ok", true)));
        when(criminalIpClient.fetchIpIntel(ip)).thenReturn(Mono.just(Map.of("ok", true)));
        when(intelligenceXClient.fetchDarkWebData(ip)).thenReturn(Mono.just(Map.of("ok", true)));
        when(correlationEngineService.buildAdvancedAnalysis(eq(ip), any(), any(), any(), any(), any()))
                .thenReturn(sampleSuccessResult(ip));

        when(mongoRepository.saveAll(anyList())).thenThrow(new RuntimeException("Mongo connection refused"));

        StepVerifier.create(service.analyzeTarget(requestFor(ip)))
                .assertNext(result -> assertEquals(7, result.getTotalRiskScore()))
                .verifyComplete();
    }

    @Test
    @DisplayName("one source fails to serialize -> only that provider's doc is skipped, others still saved")
    void oneSourceFailsSerialization_othersStillSaved() {
        String ip = "11.11.11.11";

        Object unserializable = new Object() {
            public String getValue() {
                throw new RuntimeException("boom");
            }
        };

        when(shodanClient.fetchIpInfra(ip)).thenReturn(Mono.just(unserializable));
        when(virusTotalClient.fetchUrlReputation(ip)).thenReturn(Mono.just(Map.of("ok", true)));
        when(otxClient.fetchThreatIntel(ip)).thenReturn(Mono.just(Map.of("ok", true)));
        when(criminalIpClient.fetchIpIntel(ip)).thenReturn(Mono.just(Map.of("ok", true)));
        when(intelligenceXClient.fetchDarkWebData(ip)).thenReturn(Mono.just(Map.of("ok", true)));
        when(correlationEngineService.buildAdvancedAnalysis(eq(ip), any(), any(), any(), any(), any()))
                .thenReturn(sampleSuccessResult(ip));

        StepVerifier.create(service.analyzeTarget(requestFor(ip)))
                .assertNext(result -> assertEquals(7, result.getTotalRiskScore()))
                .verifyComplete();

        ArgumentCaptor<List<RawApiResponse>> mongoCaptor = ArgumentCaptor.forClass(List.class);
        verify(mongoRepository).saveAll(mongoCaptor.capture());
        // Shodan's unserializable payload skipped; VT + OTX + CriminalIp + IntelligenceX still saved
        assertEquals(4, mongoCaptor.getValue().size());
    }
}