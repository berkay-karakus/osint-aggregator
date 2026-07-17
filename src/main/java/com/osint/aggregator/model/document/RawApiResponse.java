package com.osint.aggregator.model.document;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;
import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.index.Indexed;
import org.springframework.data.mongodb.core.mapping.Document;
import org.springframework.data.mongodb.core.mapping.Field;


@Document(collection = "raw_api_responses")
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class RawApiResponse {

    @Id
    private String id;

    @Indexed
    @Field(name = "search_history_id")
    private Long searchHistoryId;

    @Field(name = "provider")
    private String provider;

    @Field(name = "raw_data")
    private org.bson.Document rawData;

}
