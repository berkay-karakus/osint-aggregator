package com.osint.aggregator.service.integration;

import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.reactive.function.client.WebClientResponseException;

import reactor.core.publisher.Mono;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.Map;

@Service
@Slf4j
public class VirusTotalClientService {

    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(10);

    private final WebClient webClient;

    public VirusTotalClientService(WebClient.Builder webClientBuilder,
                                   @Value("${api.virustotal.base-url}") String baseUrl,
                                   @Value("${api.virustotal.key}") String apiKey) {

        this.webClient = webClientBuilder
                .baseUrl(baseUrl)
                .defaultHeader("x-apikey", apiKey)
                .build();
    }

    public Mono<Object> fetchUrlReputation(String target) {

        if (target == null || target.isBlank()) {
            log.warn("VirusTotal isteği için hedef (target) boş veya null.");
            return Mono.just(Map.of("error", "Hedef (target) boş olamaz."));
        }

        boolean isIpAddress = target.matches(
                "^(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)(\\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)){3}$");
        boolean isUrl = target.contains("/") || target.startsWith("http://") || target.startsWith("https://");

        String endPoint;
        String uriVar = target;
        String format;

        if (isIpAddress) {
            endPoint = "/ip_addresses/{target}";
            format = "IP";
        } else if (isUrl) {
            endPoint = "/urls/{target}";
            String urlToEncode = target;
            if (!urlToEncode.startsWith("http://") && !urlToEncode.startsWith("https://")) {
                urlToEncode = "http://" + urlToEncode;
            }

            uriVar = Base64.getUrlEncoder().withoutPadding().encodeToString(urlToEncode.getBytes(StandardCharsets.UTF_8));
            format = "URL";
        } else {
            endPoint = "/domains/{target}";
            format = "Domain";
        }

        log.info("VirusTotal API isteği hazırlanıyor. Format: {}, Hedef: {}", format, target);

        return this.webClient.get()
                .uri(endPoint, uriVar)
                .retrieve()
                .bodyToMono(Object.class)
                .timeout(REQUEST_TIMEOUT)
                .onErrorResume(WebClientResponseException.class, ex -> {
                    if (ex.getStatusCode().value() == 404) {
                        log.info("VirusTotal: Hedef daha önce taranmamış (404 Not Found) - {}", target);
                        return Mono.just(Map.of("error", "NOT_SCANNED"));
                    } else if (ex.getStatusCode().value() == 429) {
                        log.info("VirusTotal: Hız Sınırı (Rate Limit)", target);
                        return Mono.just(Map.of("error", "RATE_LIMIT_EXCEEDED"));
                    }
                    log.error("VirusTotal API HTTP Hatası: {} - {}", ex.getStatusCode(), ex.getMessage());
                    return Mono.just(Map.of("error", "HTTP error", "details", ex.getMessage()));

                })
                .onErrorResume(ex -> {
                    log.error("VirusTotal API bağlantı / zaman aşımı hatası", target, ex);
                    return Mono.just(Map.of("error", "CONNECTION_FAILED"));
                });
    }
}