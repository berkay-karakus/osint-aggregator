package com.osint.aggregator.config;

import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Positive;
import jakarta.validation.constraints.PositiveOrZero;
import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.context.annotation.Configuration;
import org.springframework.validation.annotation.Validated;

import java.util.ArrayList;
import java.util.List;

@Data
@Configuration
@ConfigurationProperties(prefix = "osint.correlation")
@Validated
public class ThreatIntelProperties {

    @NotNull
    private List<@Min(1) @Max(65535) Integer> criticalPorts = new ArrayList<>();

    @NotNull
    private List<@Min(1) @Max(65535) Integer> databasePorts = new ArrayList<>();

    @NotNull
    @Valid
    private Weights weights = new Weights();

    @NotNull
    @Valid
    private Sigmoid sigmoid = new Sigmoid();

    @Data
    public static class Weights {
        @PositiveOrZero
        private int vtMalicious;

        @PositiveOrZero
        private int vtSuspicious;

        @PositiveOrZero
        private int otxPulse;

        @PositiveOrZero
        private int criticalPortBase;

        @PositiveOrZero
        private int databasePortBase;

        @PositiveOrZero
        private int criminalIpDarkwebBase;

        @PositiveOrZero
        private int intelligenceXDarknetMention;

        @PositiveOrZero
        private int intelligenceXLeakMention;

        @PositiveOrZero
        private int intelligenceXPasteMention;

        @PositiveOrZero
        private int maxScoredMentionsPerCategory;


    }

    @Data
    public static class Sigmoid {
        @Positive
        private double kSteepness;

        @NotNull
        private Double x0Midpoint;
    }
}