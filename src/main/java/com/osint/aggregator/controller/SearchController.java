package com.osint.aggregator.controller;

import com.osint.aggregator.dto.request.SearchRequestDto;
import com.osint.aggregator.dto.response.ThreatReportDto;
import com.osint.aggregator.service.ThreatIntelService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;



@RestController
@RequestMapping("/api/v1/osint")
@RequiredArgsConstructor
@Slf4j
public class SearchController {

    private final ThreatIntelService threatIntelService;

    @PostMapping("/analyze")
    public ResponseEntity<ThreatReportDto> analyzeTarget(@Valid @RequestBody SearchRequestDto requestDto) {
        
        log.info("Yeni bir OSINT analizi isteği alındı. Gelen Target: {}", requestDto.getTarget());
        
        // Gelen JSON'ı DTO olarak aldık ve asıl işi yapması için doğrudan Service'e pasladık
        ThreatReportDto report = threatIntelService.analyzeTarget(requestDto);
        
        // İşlem başarıyla bittiğinde HTTP 200 (OK) statüsü ile raporu geri dönüyoruz
        return ResponseEntity.status(HttpStatus.OK).body(report);
    }
}
