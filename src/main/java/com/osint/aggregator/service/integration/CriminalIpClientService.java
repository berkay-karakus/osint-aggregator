package com.osint.aggregator.service.integration;

import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;

import java.time.Duration;
import java.util.Map;

@Service
@Slf4j
public class CriminalIpClientService {

    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(10);

    private final WebClient webClient;

    public CriminalIpClientService(WebClient.Builder webClientBuilder,
                                   @Value("${api.criminalip.base-url:https://api.criminalip.io}") String baseUrl,
                                   @Value("${api.criminalip.key}") String apiKey) {

        this.webClient = webClientBuilder
                .baseUrl(baseUrl)
                .defaultHeader("x-api-key", apiKey)
                .build();
    }

    public Mono<Object> fetchIpIntel(String ipAddress) {

        if (ipAddress == null || ipAddress.isBlank()) {
            log.warn("Criminal IP isteği için IP adresi boş veya null.");
            return Mono.just(Map.of("error", "IP adresi boş olamaz."));
        }

        log.info("Criminal IP API sorgusu hazırlanıyor. Hedef IP: {}", ipAddress);

        return this.webClient.get()
                .uri(uriBuilder -> uriBuilder
                        .path("/v1/ip/data")
                        .queryParam("ip", ipAddress)
                        .queryParam("full", true)
                        .build())
                .retrieve()
                .bodyToMono(Object.class)
                .timeout(REQUEST_TIMEOUT)
                .onErrorResume(ex -> {
                    String details = ex.getMessage() != null ? ex.getMessage() : ex.getClass().getSimpleName();
                    log.error("Criminal IP API çağrısı sırasında hata oluştu. Hedef IP: {}", ipAddress, ex);
                    return Mono.just(Map.of(
                            "error", "Criminal IP herhangi bir veri çekemedi.",
                            "details", details
                    ));
                });
    }
}