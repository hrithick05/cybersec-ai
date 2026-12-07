import { Client } from '@stomp/stompjs';
import { useEffect, useRef } from 'react';
import type { Alert } from '../api/types';
import { getToken } from '../api/client';

function wsUrl(): string {
  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  return `${proto}//${window.location.host}/ws`;
}

/**
 * Subscribes to /topic/alerts on the Spring STOMP broker. New alerts are
 * delivered only after the backend has persisted them (AFTER_COMMIT).
 */
export function useAlertStream(enabled: boolean, onAlert: (a: Alert) => void) {
  const cbRef = useRef(onAlert);
  cbRef.current = onAlert;

  useEffect(() => {
    if (!enabled) return;
    const client = new Client({
      brokerURL: undefined,
      webSocketFactory: () => new WebSocket(wsUrl()),
      reconnectDelay: 3000,
      heartbeatIncoming: 10000,
      heartbeatOutgoing: 10000,
      onConnect: () => {
        client.subscribe('/topic/alerts', (msg) => {
          try {
            cbRef.current(JSON.parse(msg.body) as Alert);
          } catch {
            /* malformed frame */
          }
        });
      },
    });
    void getToken(); // token presence already gates the UI; /ws is permitAll
    client.activate();
    return () => {
      void client.deactivate();
    };
  }, [enabled]);
}
