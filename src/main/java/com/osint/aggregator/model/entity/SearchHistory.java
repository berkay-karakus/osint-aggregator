package com.osint.aggregator.model.entity;

import jakarta.persistence.*;
import java.time.LocalDateTime;

import org.hibernate.annotations.CreationTimestamp;

import lombok.*;

@Entity
@Table(name = "search_history")
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class SearchHistory {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false)
    private String target;

    @Column(name = "total_risk_score")
    private Integer totalRiskScore;
    
    @CreationTimestamp
    @Column(name = "search_date", updatable = false)
    private LocalDateTime searchDate;

}
