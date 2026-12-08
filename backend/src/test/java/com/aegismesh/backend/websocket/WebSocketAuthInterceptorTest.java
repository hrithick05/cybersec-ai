package com.aegismesh.backend.websocket;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.aegismesh.backend.security.AppUser;
import com.aegismesh.backend.security.AppUserRepository;
import com.aegismesh.backend.security.AppRole;
import com.aegismesh.backend.security.JwtService;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.springframework.messaging.Message;
import org.springframework.messaging.MessageChannel;
import org.springframework.messaging.simp.stomp.StompCommand;
import org.springframework.messaging.simp.stomp.StompHeaderAccessor;
import org.springframework.messaging.support.MessageBuilder;

/**
 * Phase 1 acceptance: a WebSocket client authenticated for tenant A can never
 * subscribe to (and therefore never receive) tenant B topics.
 */
class WebSocketAuthInterceptorTest {

    private final JwtService jwtService = mock(JwtService.class);
    private final AppUserRepository users = mock(AppUserRepository.class);
    private final WebSocketAuthInterceptor interceptor =
            new WebSocketAuthInterceptor(jwtService, users);
    private final MessageChannel channel = mock(MessageChannel.class);

    private Message<?> subscribe(String destination, Map<String, Object> session) {
        StompHeaderAccessor accessor = StompHeaderAccessor.create(StompCommand.SUBSCRIBE);
        accessor.setDestination(destination);
        accessor.setSessionAttributes(new java.util.HashMap<>(session));
        return MessageBuilder.createMessage(new byte[0], accessor.getMessageHeaders());
    }

    @Test
    void subscribeToOwnTenantTopicIsAllowed() {
        Message<?> message = subscribe(
                "/topic/tenants/acme/alerts",
                Map.of(WebSocketAuthInterceptor.SESSION_TENANT, "acme",
                        WebSocketAuthInterceptor.SESSION_USER, "alice"));

        assertThat(interceptor.preSend(message, channel)).isSameAs(message);
    }

    @Test
    void subscribeToOtherTenantTopicIsDropped() {
        Message<?> message = subscribe(
                "/topic/tenants/beta/alerts",
                Map.of(WebSocketAuthInterceptor.SESSION_TENANT, "acme",
                        WebSocketAuthInterceptor.SESSION_USER, "alice"));

        assertThat(interceptor.preSend(message, channel)).isNull();
    }

    @Test
    void subscribeWithoutSessionTenantIsDropped() {
        Message<?> message = subscribe(
                "/topic/tenants/acme/alerts", Map.of());

        assertThat(interceptor.preSend(message, channel)).isNull();
    }

    @Test
    void subscribeToNonTenantTopicIsDropped() {
        Message<?> message = subscribe(
                "/topic/alerts",
                Map.of(WebSocketAuthInterceptor.SESSION_TENANT, "acme"));

        assertThat(interceptor.preSend(message, channel)).isNull();
    }

    @Test
    void connectStoresTenantFromAuthenticatedUser() {
        AppUser user = new AppUser("alice", "hash", AppRole.ANALYST, "acme");
        when(jwtService.isValid("token")).thenReturn(true);
        when(jwtService.extractSubject("token")).thenReturn("alice");
        when(users.findByUsername("alice")).thenReturn(Optional.of(user));

        StompHeaderAccessor accessor = StompHeaderAccessor.create(StompCommand.CONNECT);
        accessor.addNativeHeader("Authorization", "Bearer token");
        Map<String, Object> session = new java.util.HashMap<>();
        accessor.setSessionAttributes(session);
        Message<?> message = MessageBuilder.createMessage(
                new byte[0], accessor.getMessageHeaders());

        Message<?> result = interceptor.preSend(message, channel);

        assertThat(result).isNotNull();
        assertThat(session.get(WebSocketAuthInterceptor.SESSION_TENANT)).isEqualTo("acme");
        assertThat(session.get(WebSocketAuthInterceptor.SESSION_USER)).isEqualTo("alice");
    }
}
