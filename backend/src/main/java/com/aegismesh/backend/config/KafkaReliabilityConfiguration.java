package com.aegismesh.backend.config;

import com.aegismesh.backend.security.PoisonKafkaMessageException;
import org.apache.kafka.common.TopicPartition;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.kafka.config.TopicBuilder;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.kafka.listener.CommonErrorHandler;
import org.springframework.kafka.listener.DeadLetterPublishingRecoverer;
import org.springframework.kafka.listener.DefaultErrorHandler;
import org.springframework.kafka.support.serializer.DeserializationException;
import org.springframework.util.backoff.FixedBackOff;
import org.apache.kafka.clients.admin.NewTopic;

@Configuration
public class KafkaReliabilityConfiguration {

    @Bean
    public CommonErrorHandler kafkaErrorHandler(
            KafkaTemplate<String, String> kafkaTemplate,
            @Value("${app.kafka.retry-backoff-ms:1000}") long backoffMs,
            @Value("${app.kafka.retry-attempts:3}") long retryAttempts
    ) {
        DeadLetterPublishingRecoverer recoverer = new DeadLetterPublishingRecoverer(
                kafkaTemplate,
                (record, exception) -> new TopicPartition(record.topic() + ".dlq", -1)
        );
        DefaultErrorHandler handler = new DefaultErrorHandler(
                recoverer, new FixedBackOff(backoffMs, retryAttempts));
        handler.addNotRetryableExceptions(
                PoisonKafkaMessageException.class, DeserializationException.class);
        return handler;
    }

    @Bean
    public NewTopic alertsDeadLetterTopic(
            @Value("${app.kafka.alert-topic:alerts.detected}") String topic
    ) {
        return TopicBuilder.name(topic + ".dlq").partitions(1).replicas(1).build();
    }

    @Bean
    public NewTopic actionProposalsDeadLetterTopic(
            @Value("${app.kafka.action-proposed-topic:actions.proposed}") String topic
    ) {
        return TopicBuilder.name(topic + ".dlq").partitions(1).replicas(1).build();
    }

    @Bean
    public NewTopic incidentEventsDeadLetterTopic(
            @Value("${app.kafka.incident-topic:incidents.created}") String topic
    ) {
        return TopicBuilder.name(topic + ".dlq").partitions(1).replicas(1).build();
    }
}
