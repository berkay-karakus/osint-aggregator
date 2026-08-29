package com.osint.aggregator.service.integration;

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
public class AlienVaultOtxClientService {

    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(10);

    private final WebClient webClient;

    public AlienVaultOtxClientService(WebClient.Builder webClientBuilder,
                                      @Value("${api.otx.base-url:https://otx.alienvault.com/api/v1}") String baseUrl,
                                      @Value("${api.otx.key}") String apiKey) {

        this.webClient = webClientBuilder
                .baseUrl(baseUrl)
                .defaultHeader("X-OTX-API-KEY", apiKey)
                .build();
    }

    public Mono<Object> fetchThreatIntel(String target) {

        if (target == null || target.isBlank()) {
            log.warn("OTX isteği için hedef boş veya null.");
            return Mono.just(Map.of("error", "Hedef boş olamaz."));
        }

        boolean isIpAddress = target.matches("^([0-9]{1,3}\\.){3}[0-9]{1,3}$");
        boolean isUrl = target.contains("/") || target.startsWith("http://") || target.startsWith("https://");

        String endPoint;
        String uriVar = target;
        String format;

        if (isIpAddress) {
            endPoint = "/indicators/IPv4/{target}/general";
            format = "IP";
        } else if (isUrl) {
            endPoint = "/indicators/url/{target}/general";
            format = "URL";
            if (!uriVar.startsWith("http://") && !uriVar.startsWith("https://")) {
                uriVar = "http://" + uriVar;
            }
        } else {
            endPoint = "/indicators/domain/{target}/general";
            format = "Domain";
        }

        log.info("AlienVault OTX API isteği hazırlanıyor. Format: {}, Hedef: {}", format, target);

        return this.webClient.get()
                .uri(endPoint, uriVar)
                .retrieve()
                .bodyToMono(Object.class)
                .timeout(REQUEST_TIMEOUT)
                .onErrorResume(WebClientResponseException.class, ex -> {
                    if (ex.getStatusCode().value() == 404 || ex.getStatusCode().value() == 400) {
                        log.info("AlienVault OTX: Hedef için istihbarat bulunamadı - {}", target);
                        return Mono.just(Map.of("error", "NOT_FOUND"));
                    } else if (ex.getStatusCode().value() == 403) {
                        log.warn("AlienVault OTX: Yetki hatası");
                        return Mono.just(Map.of("error", "UNAUTHORIZED"));
                    }
                    log.error("AlienVault OTX API HTTP Hatası: {} - {}", ex.getStatusCode(), ex.getMessage());
                    return Mono.just(Map.of("error", "HTTP_ERROR", "details", ex.getMessage()));
                })
                .onErrorResume(ex -> {
                    log.error("AlienVault OTX API bağlantı/zaman aşımı hatası. Hedef: {}", target, ex);
                    return Mono.just(Map.of("error", "CONNECTION_FAILED"));
                });
    }
}