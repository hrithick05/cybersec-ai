import { Client } from '@stomp/stompjs';
import { useEffect, useRef } from 'react';
import type { Alert } from '../api/types';
import { getTenant, getToken } from '../api/client';

function wsUrl(): string {
  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  return `${proto}//${window.location.host}/ws`;
}

/**
 * Subscribes to the tenant-scoped STOMP topic
 * (/topic/tenants/{tenant}/alerts). New alerts are delivered only after the
 * backend has persisted them (AFTER_COMMIT). The CONNECT frame carries the
 * JWT so the server can authorize the tenant subscription.
 */
export function useAlertStream(enabled: boolean, onAlert: (a: Alert) => void) {
  const cbRef = useRef(onAlert);
  cbRef.current = onAlert;

  useEffect(() => {
    if (!enabled) return;
    const tenant = getTenant() ?? 'default';
    const token = getToken();
    const client = new Client({
      brokerURL: undefined,
      webSocketFactory: () => new WebSocket(wsUrl()),
      reconnectDelay: 3000,
      heartbeatIncoming: 10000,
      heartbeatOutgoing: 10000,
      connectHeaders: token ? { Authorization: `Bearer ${token}` } : {},
      onConnect: () => {
        client.subscribe(`/topic/tenants/${tenant}/alerts`, (msg) => {
          try {
            cbRef.current(JSON.parse(msg.body) as Alert);
          } catch {
            /* malformed frame */
          }
        });
      },
    });
    client.activate();
    return () => {
      void client.deactivate();
    };
  }, [enabled]);
}
