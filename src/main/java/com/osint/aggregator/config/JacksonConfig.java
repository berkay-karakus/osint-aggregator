package com.osint.aggregator.config;

import tools.jackson.core.json.JsonWriteFeature;
import org.springframework.boot.jackson.autoconfigure.JsonMapperBuilderCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class JacksonConfig {

    @Bean
    public JsonMapperBuilderCustomizer jsonMapperBuilderCustomizer() {
        return builder ->
                builder.enable(JsonWriteFeature.WRITE_NUMBERS_AS_STRINGS);
    }

}