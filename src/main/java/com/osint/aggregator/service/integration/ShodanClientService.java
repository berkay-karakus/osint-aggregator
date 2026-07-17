package com.osint.aggregator.service.integration;

import org.springframework.beans.factory.annotation.Value;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.reactive.function.client.WebClientResponseException;
import reactor.core.publisher.Mono;

import java.util.Map;

@Service
@Slf4j
public class ShodanClientService {

    private final WebClient webClient;
    private final String apiKey;

    public ShodanClientService(WebClient.Builder webClientBuilder,
                               @Value("${api.shodan.base-url}") String baseUrl,
                               @Value("${api.shodan.key}") String apiKey) {

            // 1. MÜDAHALE: Shodan güvenlik duvarına (WAF) takılmamak için tarayıcı kimliği ekliyoruz
            this.webClient = webClientBuilder
                    .baseUrl(baseUrl)
                    .defaultHeader("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 OSINT-Aggregator/1.0")
                    .build();
            this.apiKey = apiKey;
    }


    public Mono<Object> fetchIpInfra(String targetIp) {
        log.info("Shodan API sorgusu asenkron olarak başlatıldı. Hedef IP: {}", targetIp);
       
        return this.webClient.get()
                    .uri(uriBuilder -> uriBuilder
                        .path("/shodan/host/{ip}")
                        .queryParam("key", apiKey)
                        .build(targetIp))
                    .retrieve()
                    .bodyToMono(Object.class)
                    .onErrorResume(ex -> {
                        // 2. MÜDAHALE: Shodan'ın 403 hatasının altındaki GERÇEK sebebi (JSON) yakalıyoruz
                        String shodanErrorMessage = "Bilinmeyen API Hatası";
                        if (ex instanceof WebClientResponseException) {
                            WebClientResponseException wce = (WebClientResponseException) ex;
                            shodanErrorMessage = wce.getResponseBodyAsString();
                            log.error("Shodan 403 Reason {}", shodanErrorMessage);
                        }

                        // NullPointerException güvenlik kilidi
                        String safeErrorMessage = ex.getMessage() != null ? ex.getMessage() : "Bilinmeyen Hata";
                        log.error("Shodan API çağrısında hata oluştu: {}", safeErrorMessage);
                        
                        return Mono.just(Map.of("error", "Shodan veri çekemedi", "details", safeErrorMessage, "shodan_response", shodanErrorMessage));
                    });
    }
}