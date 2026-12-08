package com.aegismesh.backend.websocket;

import com.aegismesh.backend.security.AppUser;
import com.aegismesh.backend.security.AppUserRepository;
import com.aegismesh.backend.security.JwtService;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.springframework.messaging.Message;
import org.springframework.messaging.MessageChannel;
import org.springframework.messaging.simp.stomp.StompCommand;
import org.springframework.messaging.simp.stomp.StompHeaderAccessor;
import org.springframework.messaging.support.ChannelInterceptor;
import org.springframework.messaging.support.MessageHeaderAccessor;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.stereotype.Component;

/**
 * STOMP inbound interceptor. At CONNECT it validates the optional
 * {@code Authorization: Bearer <jwt>} header and records the user's tenant in
 * the session attributes. SUBSCRIBE frames to
 * {@code /topic/tenants/{tenant}/...} are only delivered when the session
 * tenant matches the topic tenant, so a client can never receive another
 * tenant's alerts.
 */
@Component
public class WebSocketAuthInterceptor implements ChannelInterceptor {

    public static final String SESSION_TENANT = "wsTenant";
    public static final String SESSION_USER = "wsUser";

    private static final Pattern TENANT_TOPIC =
            Pattern.compile("^/topic/tenants/([a-z0-9][a-z0-9-]{0,62})/.*$");

    private final JwtService jwtService;
    private final AppUserRepository users;

    public WebSocketAuthInterceptor(JwtService jwtService, AppUserRepository users) {
        this.jwtService = jwtService;
        this.users = users;
    }

    @Override
    public Message<?> preSend(Message<?> message, MessageChannel channel) {
        var accessor = MessageHeaderAccessor.getAccessor(message, StompHeaderAccessor.class);
        if (accessor == null) {
            return message;
        }
        StompCommand command = accessor.getCommand();
        if (command == null) {
            return message;
        }
        Map<String, Object> sessionAttributes = accessor.getSessionAttributes();
        switch (command) {
            case CONNECT -> handleConnect(accessor, sessionAttributes);
            case SUBSCRIBE -> {
                if (!authorizeSubscribe(accessor, sessionAttributes)) {
                    return null;
                }
            }
            default -> {
            }
        }
        return message;
    }

    private void handleConnect(StompHeaderAccessor accessor,
                               Map<String, Object> sessionAttributes) {
        if (sessionAttributes == null) {
            return;
        }
        String auth = firstHeader(accessor, "Authorization");
        if (auth == null || !auth.startsWith("Bearer ")) {
            return;
        }
        String token = auth.substring(7);
        if (!jwtService.isValid(token)) {
            return;
        }
        String subject = jwtService.extractSubject(token);
        users.findByUsername(subject)
                .filter(AppUser::isEnabled)
                .ifPresent(user -> {
                    sessionAttributes.put(SESSION_TENANT, user.getTenantId());
                    sessionAttributes.put(SESSION_USER, user.getUsername());
                });
    }

    private boolean authorizeSubscribe(StompHeaderAccessor accessor,
                                       Map<String, Object> sessionAttributes) {
        String destination = accessor.getDestination();
        if (destination == null) {
            return false;
        }
        Matcher matcher = TENANT_TOPIC.matcher(destination);
        if (!matcher.matches()) {
            return false;
        }
        if (sessionAttributes == null) {
            return false;
        }
        Object tenant = sessionAttributes.get(SESSION_TENANT);
        return tenant != null && tenant.equals(matcher.group(1));
    }

    private static String firstHeader(StompHeaderAccessor accessor, String name) {
        List<String> values = accessor.getNativeHeader(name);
        return values == null || values.isEmpty() ? null : values.get(0);
    }
}
