package com.aegismesh.backend.action;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class ActionTargetValidatorTest {

    @Test
    void onlyPublicNumericAddressesCanBeSimulated() {
        assertThat(ActionTargetValidator.isPublicIp("8.8.8.8")).isTrue();
        assertThat(ActionTargetValidator.isPublicIp("10.2.3.4")).isFalse();
        assertThat(ActionTargetValidator.isPublicIp("192.168.1.20")).isFalse();
        assertThat(ActionTargetValidator.isPublicIp("attacker.example")).isFalse();
    }
}
