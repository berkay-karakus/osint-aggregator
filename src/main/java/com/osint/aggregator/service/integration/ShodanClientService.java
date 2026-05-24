package com.osint.aggregator.service.integration;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;

import java.util.HashMap;
import java.util.Map;

@Service
@RequiredArgsConstructor
@Slf4j
public class ShodanClientService {

    private final WebClient.Builder webClientBuilder;

    public Mono<Object> fetchIpInfra(String target) {
        log.info("Shodan API sorgusu asenkron olarak başlatıldı: {}", target);

        // Gerçek entegrasyonda baseUrl: https://api.shodan.io/
        return webClientBuilder.build()
                .get()
                .uri("https://httpbin.org/json") // mock endpoint
                .retrieve()
                .bodyToMono(Object.class)
                .onErrorResume(e -> {
                    log.error("Shodan API çağrısı sırasında hata oluştu: {}", e.getMessage());
                    Map<String, String> errorFallback = new HashMap<>();
                    errorFallback.put("provider", "Shodan");
                    errorFallback.put("error", "Veri alınamadı: " + e.getMessage());
                    return Mono.just(errorFallback);
                });
    }

}
