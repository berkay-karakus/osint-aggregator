package com.osint.aggregator.service.integration;

import tools.jackson.databind.JsonNode;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.reactive.function.client.WebClientResponseException;
import reactor.core.publisher.Mono;

import java.time.Duration;
import java.util.Map;

@Service
@Slf4j
public class IntelligenceXClientService {
    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(15);
    private final WebClient webClient;

    public IntelligenceXClientService(WebClient.Builder webClientBuilder,
                                      @Value("${api.intelligance.base-url}") String baseUrl,
                                      @Value("${api.intelligance.key}") String apiKey) {
                                        
            this.webClient = webClientBuilder
                    .baseUrl(baseUrl)
                    .defaultHeader("x-key", apiKey)
                    .build();
     }

     public Mono<Object> fetchDarkWebData(String target) {
        if (target == null || target.isBlank()) {
            return Mono.just(Map.of("error", "Target cannot be empty"));
        }

        String cleanTarget = target.replaceFirst("^(http://|https://)", "").split("/")[0];
        log.info("Intelligence X: Arama başlatılıyor. Hedef: {}", cleanTarget);

        Map<String, Object> requestBody = Map.of(
                    "term", cleanTarget,
                    "maxresults", 100,
                    "media", 0,
                    "sort", 2,
                    "terminate", new Object[0]
        );

        return this.webClient.post()
                .uri("/intelligent/search")
                .bodyValue(requestBody)
                .retrieve()
                .bodyToMono(JsonNode.class)
                .timeout(REQUEST_TIMEOUT)
                .flatMap(initResponse -> {
                    if (initResponse.has("id")) {
                        String searchId = initResponse.get("id").asString();
                        log.info("Intelligence X: Arama ID alındı ({}), sonuçlar bekleniyor...", searchId);
                        
                        return Mono.delay(Duration.ofSeconds(2))
                                .flatMap(delay -> fetchResults(searchId, cleanTarget));
                    } else {
                        log.warn("Intelligence X: Arama ID'si alınamadı.");
                        return Mono.just(Map.of("error", "NO_SEARCH_ID"));
                    }
                })
                .onErrorResume(WebClientResponseException.class, ex -> {
                    if (ex.getStatusCode().value() == 401) {
                        log.warn("Intelligence X: Yetkisiz erişim (API Key geçersiz).");
                        return Mono.just(Map.of("error", "UNAUTHORIZED"));
                    } else if (ex.getStatusCode().value() == 402) {
                        log.warn("Intelligence X: Kredi yetersiz (Payment Required).");
                        return Mono.just(Map.of("error", "PAYMENT_REQUIRED"));
                    } else if (ex.getStatusCode().value() == 400) {
                        log.warn("Intelligence X: Geçersiz input (Bad Request).");
                        return Mono.just(Map.of("error", "BAD_REQUEST"));
                    }
                    log.error("Intelligence X API HTTP Hatası: {}", ex.getStatusCode());
                    return Mono.just(Map.of("error", "HTTP_ERROR", "details", ex.getMessage()));
                })
                .onErrorResume(ex -> {
                    log.error("Intelligence X API bağlantı hatası. Hedef: {}", cleanTarget, ex);
                    return Mono.just(Map.of("error", "CONNECTION_FAILED"));
                });
     }

    private Mono<Object> fetchResults(String searchId, String target) {
        return this.webClient.get()
                .uri(uriBuilder -> uriBuilder
                        .path("/intelligent/search/result")
                        .queryParam("id", searchId)
                        .queryParam("limit", 100)
                        .build())
                .retrieve()
                .bodyToMono(Object.class)
                .timeout(REQUEST_TIMEOUT)
                .onErrorResume(ex -> {
                    log.error("Intelligence X Sonuç getirme hatası. Hedef: {}", target, ex);
                    return Mono.just(Map.of("error", "RESULT_FETCH_FAILED"));
                });
    }

}
