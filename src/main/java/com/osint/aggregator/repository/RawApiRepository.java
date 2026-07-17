package com.osint.aggregator.repository;

import com.osint.aggregator.model.document.RawApiResponse;
import org.springframework.data.mongodb.repository.MongoRepository;
import org.springframework.stereotype.Repository;

@Repository
public interface RawApiRepository extends MongoRepository<RawApiResponse, String>{

}