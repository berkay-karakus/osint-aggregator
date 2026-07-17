package com.osint.aggregator.service.integration;

import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;
import java.util.Base64;

import java.nio.charset.StandardCharsets;
import java.util.Map;

@Service
@Slf4j
public class VirusTotalClientService {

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
        
        boolean isIpAddress = target.matches("^([0-9]{1,3}\\\\.){3}[0-9]{1,3}$");
        boolean isUrl = target.contains("/") || target.startsWith("http://");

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
                    .onErrorResume(ex -> {
                        log.error("VirusTotal API çağrısı sırasında hata oluştu. {}", ex.getMessage());
                        return Mono.just(Map.of("error", "VirusTotal herhangi bir veri çekemedi.", "details", ex.getMessage()));
                    });
        }
    
}