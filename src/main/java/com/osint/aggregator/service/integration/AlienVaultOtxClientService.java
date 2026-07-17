package com.osint.aggregator.service.integration;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.web.reactive.function.client.WebClient;
import lombok.extern.slf4j.Slf4j;
import reactor.core.publisher.Mono;

@Service
@Slf4j
public class AlienVaultOtxClientService {

    private final WebClient webClient;

    public AlienVaultOtxClientService(WebClient.Builder webClientBuilder,
                                        @Value("${api.otx.base-url:https://otx.alienvault.com/api/v1}") String baseUrl,
                                        @Value("${api.otx.key}") String apiKey) {

                this.webClient = webClientBuilder
                                .baseUrl(baseUrl)
                                .defaultHeader("X-OTX-API-KEY", apiKey)
                                .build();
    }


}
