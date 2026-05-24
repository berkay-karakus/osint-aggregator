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

public class VirusTotalClientService {

    private final WebClient.Builder webClientBuilder;

    public Mono<Object> fetchUrlReputation(String target) {
        log.info("VirusTotal API sorgusu asenkron olarak başlatıldı: {}", target);

        // Gerçek entegrasyonda baseUrl: https://www.virustotal.com/api/v3/
        return webClientBuilder.build()
                .get()
                .uri("https://httpbin.org/json") // mock endpoint
                // .header("x-apikey", "GERCEK_API_KEYIN") -> İleride burayı açacağız
                .retrieve()
                .bodyToMono(Object.class) // Gelen devasa JSON'ı MongoDB'ye doğrudan basabilmek için Object (Map) olarak yakalıyoruz
                .onErrorResume(e -> {
                    log.error("VirusTotal API çağrısı sırasında hata oluştu: {}", e.getMessage());
                    // Circuit Breaker mantığının ilk adımı: API çökerse uygulamanın patlamaması için boş/hatalı bir map dönüyoruz
                    Map<String, String> errorFallback = new HashMap<>();
                    errorFallback.put("provider", "VirusTotal");
                    errorFallback.put("error", "Veri alınamadı: " + e.getMessage());
                    return Mono.just(errorFallback);
                });
    }

}
