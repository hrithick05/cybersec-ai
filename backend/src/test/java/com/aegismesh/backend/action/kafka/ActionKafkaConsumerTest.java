package com.aegismesh.backend.action.kafka;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;

import com.aegismesh.backend.action.ActionService;
import com.aegismesh.backend.action.dto.ActionProposalEvent;
import com.aegismesh.backend.security.PoisonKafkaMessageException;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.validation.Validation;
import jakarta.validation.Validator;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class ActionKafkaConsumerTest {

    private final ActionService actionService = mock(ActionService.class);
    private ActionKafkaConsumer consumer;

    @BeforeEach
    void setUp() {
        Validator validator = Validation.buildDefaultValidatorFactory().getValidator();
        consumer = new ActionKafkaConsumer(actionService, new ObjectMapper(), validator);
    }

    @Test
    void malformedProposalIsMarkedAsPoisonForDeadLetterHandling() {
        assertThrows(PoisonKafkaMessageException.class,
                () -> consumer.onActionProposal("{not json"));
    }

    @Test
    void prohibitedProposalIsMarkedAsPoisonForDeadLetterHandling() {
        String prohibited = """
                {
                  "proposalId": "proposal-1",
                  "incidentId": 1,
                  "actionType": "SHELL_EXECUTE",
                  "target": "8.8.8.8",
                  "reasoning": "not permitted",
                  "risk": "unsafe",
                  "alternatives": ["monitor"],
                  "evidence": []
                }
                """;
        doThrow(new IllegalArgumentException("action is not permitted"))
                .when(actionService).propose(any(ActionProposalEvent.class));

        assertThrows(PoisonKafkaMessageException.class,
                () -> consumer.onActionProposal(prohibited));
    }
}
