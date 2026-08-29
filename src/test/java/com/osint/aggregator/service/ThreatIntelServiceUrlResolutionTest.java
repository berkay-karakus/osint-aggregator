package com.osint.aggregator.service;

import com.osint.aggregator.dto.AnalysisResultsDTO;
import com.osint.aggregator.dto.request.SearchRequestDto;
import com.osint.aggregator.exception.UnresolvableTargetException;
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
import org.mockito.MockedStatic;
import org.mockito.junit.jupiter.MockitoExtension;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;
import tools.jackson.databind.json.JsonMapper;

import org.junit.jupiter.api.AfterEach;
import reactor.core.scheduler.Scheduler;
import reactor.core.scheduler.Schedulers;

import java.util.concurrent.ThreadFactory;


import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class ThreatIntelServiceUrlResolutionTest {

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
            sh.setId(1L);
        }
        return sh;
    });

    lenient().when(shodanClient.fetchIpInfra(anyString())).thenReturn(Mono.just(Map.of()));
    lenient().when(virusTotalClient.fetchUrlReputation(anyString())).thenReturn(Mono.just(Map.of()));
    lenient().when(otxClient.fetchThreatIntel(anyString())).thenReturn(Mono.just(Map.of()));
    lenient().when(criminalIpClient.fetchIpIntel(anyString())).thenReturn(Mono.just(Map.of()));
    lenient().when(intelligenceXClient.fetchDarkWebData(anyString())).thenReturn(Mono.just(Map.of()));
    lenient().when(correlationEngineService.buildAdvancedAnalysis(anyString(), any(), any(), any(), any(), any()))
            .thenReturn(AnalysisResultsDTO.builder().totalRiskScore(0).status(ApiStatus.SUCCESS).build());

    // Force boundedElastic() to run synchronously on the test thread, so MockedStatic<InetAddress>
    // (thread-scoped) actually intercepts the DNS call instead of falling through to the real network.
    Schedulers.setFactory(new Schedulers.Factory() {
        @Override
        public Scheduler newBoundedElastic(int threadCap, int queuedTaskCap,
                                             ThreadFactory threadFactory, int ttlSeconds) {
            return Schedulers.immediate();
        }
    });
}
  

    @AfterEach
    void tearDown() {
        Schedulers.resetFactory();
    }

    /** Captures what value ultimately reached shodanClient.fetchIpInfra(...) — the end result of extractDomain + resolveTargetToIp combined. */
    private String capturedShodanArg() {
        ArgumentCaptor<String> captor = ArgumentCaptor.forClass(String.class);
        verify(shodanClient).fetchIpInfra(captor.capture());
        return captor.getValue();
    }

    @Test
    @DisplayName("plain IP target -> no DNS lookup, passed through as-is")
    void plainIpTarget_passesThroughDirectly() {
        StepVerifier.create(service.analyzeTarget(new SearchRequestDto("192.168.1.1")))
                .expectNextCount(1)
                .verifyComplete();

        assertEquals("192.168.1.1", capturedShodanArg());
    }

    @Test
    @DisplayName("https URL with IP host and path -> host extracted correctly, no DNS lookup")
    void httpsUrlWithIpHost_extractsHostCorrectly() {
        StepVerifier.create(service.analyzeTarget(new SearchRequestDto("https://192.168.1.1/some/path")))
                .expectNextCount(1)
                .verifyComplete();

        assertEquals("192.168.1.1", capturedShodanArg());
    }

    @Test
    @DisplayName("http URL with IP host and port -> port stripped, host extracted correctly")
    void httpUrlWithIpHostAndPort_stripsPort() {
        StepVerifier.create(service.analyzeTarget(new SearchRequestDto("http://192.168.1.1:8080")))
                .expectNextCount(1)
                .verifyComplete();

        assertEquals("192.168.1.1", capturedShodanArg());
    }

    @Test
    @DisplayName("domain target resolves via DNS -> resolved IP passed to Shodan")
    void domainTarget_resolvesViaMockedDns() {
        try (MockedStatic<InetAddress> mockedInet = mockStatic(InetAddress.class)) {
            InetAddress fakeAddress = mock(InetAddress.class);
            when(fakeAddress.getHostAddress()).thenReturn("93.184.216.34");
            mockedInet.when(() -> InetAddress.getByName("example.com")).thenReturn(fakeAddress);

            StepVerifier.create(service.analyzeTarget(new SearchRequestDto("example.com")))
                    .expectNextCount(1)
                    .verifyComplete();

            assertEquals("93.184.216.34", capturedShodanArg());
        }
    }

    @Test
    @DisplayName("https URL with domain host -> host extracted, then resolved via DNS")
    void httpsUrlWithDomainHost_extractsThenResolves() {
        try (MockedStatic<InetAddress> mockedInet = mockStatic(InetAddress.class)) {
            InetAddress fakeAddress = mock(InetAddress.class);
            when(fakeAddress.getHostAddress()).thenReturn("93.184.216.34");
            mockedInet.when(() -> InetAddress.getByName("example.com")).thenReturn(fakeAddress);

            StepVerifier.create(service.analyzeTarget(new SearchRequestDto("https://example.com/path?query=1")))
                    .expectNextCount(1)
                    .verifyComplete();

            assertEquals("93.184.216.34", capturedShodanArg());
        }
    }

    @Test
    @DisplayName("unresolvable domain -> UnresolvableTargetException propagates as an error signal")
    void unresolvableDomain_propagatesError() {
        try (MockedStatic<InetAddress> mockedInet = mockStatic(InetAddress.class)) {
            mockedInet.when(() -> InetAddress.getByName("doesnotexist.invalid"))
                    .thenThrow(new UnknownHostException("doesnotexist.invalid"));

            StepVerifier.create(service.analyzeTarget(new SearchRequestDto("doesnotexist.invalid")))
                    .expectErrorMatches(ex -> ex instanceof UnresolvableTargetException)
                    .verify();
        }
    }

    @Test
    @DisplayName("malformed URL for extractDomain -> falls back to raw input, resolution still attempted")
    void malformedUrl_fallsBackToRawInputForResolution() {
        try (MockedStatic<InetAddress> mockedInet = mockStatic(InetAddress.class)) {
            mockedInet.when(() -> InetAddress.getByName("exa mple.com"))
                    .thenThrow(new UnknownHostException("bad host"));

            StepVerifier.create(service.analyzeTarget(new SearchRequestDto("exa mple.com")))
                    .expectErrorMatches(ex -> ex instanceof UnresolvableTargetException)
                    .verify();
        }
    }
}