package com.osint.aggregator.controller;

import com.osint.aggregator.dto.AnalysisResultsDTO;
import com.osint.aggregator.dto.request.SearchRequestDto;
import com.osint.aggregator.service.ThreatIntelService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import reactor.core.publisher.Mono;

@RestController
@RequestMapping("/api/v1/osint")
@RequiredArgsConstructor
@Slf4j
public class SearchController {

    private final ThreatIntelService threatIntelService;

    @PostMapping("/analyze")
    public Mono<ResponseEntity<AnalysisResultsDTO>> analyzeTarget(@Valid @RequestBody SearchRequestDto requestDto) {
        
        log.info("Yeni bir OSINT analizi isteği alındı. Gelen Target: {}", requestDto.getTarget());
        
        return threatIntelService.analyzeTarget(requestDto)
                .map(report -> ResponseEntity.status(HttpStatus.OK).body(report))
                .defaultIfEmpty(ResponseEntity.notFound().build());
    }
}