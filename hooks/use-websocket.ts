'use client';

import { useEffect, useRef, useState, useCallback } from 'react';
import { io, Socket } from 'socket.io-client';
import { LiveEvent } from '@/lib/types/api';

const DEFAULT_API_URL =
  process.env.NEXT_PUBLIC_API_URL ||
  (typeof window !== 'undefined' ? window.location.origin : 'http://localhost:3000');
const DEFAULT_WS_URL = process.env.NEXT_PUBLIC_WS_URL || DEFAULT_API_URL;

function isLocalhostUrl(url: string): boolean {
  try {
    const parsed = new URL(url);
    return parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1';
  } catch {
    return false;
  }
}

export function getRuntimeWsUrl(wsUrlOverride?: string): string {
  if (wsUrlOverride?.trim()) return wsUrlOverride.trim();
  if (typeof window !== 'undefined') {
    const browserIsLocalhost =
      window.location.hostname === 'localhost' || window.location.hostname === '127.0.0.1';
    const storedWs = localStorage.getItem('ws_url')?.trim();
    if (storedWs && (browserIsLocalhost || !isLocalhostUrl(storedWs))) {
      return storedWs;
    }
    const storedApi = localStorage.getItem('api_url')?.trim();
    if (storedApi && (browserIsLocalhost || !isLocalhostUrl(storedApi))) {
      return storedApi;
    }
    return window.location.origin;
  }
  return DEFAULT_WS_URL;
}

interface UseWebSocketOptions {
  autoConnect?: boolean;
  organizationId?: string;
  apiKey?: string;
  wsUrl?: string;
  paused?: boolean;
  onConnect?: () => void;
  onDisconnect?: () => void;
  onError?: (error: Error) => void;
}

interface UseWebSocketReturn {
  socket: Socket | null;
  isConnected: boolean;
  connectionError: string | null;
  transport: string | null;
  events: LiveEvent[];
  connect: () => void;
  disconnect: () => void;
  subscribe: (organizationId: string) => void;
  unsubscribe: (organizationId: string) => void;
  clearEvents: () => void;
  refreshHistory: () => Promise<void>;
}

function normalizeLiveEvent(raw: any, fallbackType: LiveEvent['type'] = 'detection'): LiveEvent {
  const rawType = String(raw?.type || fallbackType) as LiveEvent['type'];
  return {
    id: String(raw?.id || `${rawType}-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`),
    type: rawType,
    message: String(raw?.message || raw?.title || `Event: ${rawType}`),
    timestamp: raw?.timestamp ? new Date(raw.timestamp) : new Date(),
    data: raw?.data ?? raw,
  };
}

function mergeUniqueEvents(incoming: LiveEvent[], existing: LiveEvent[]): LiveEvent[] {
  const seen = new Set<string>();
  const merged: LiveEvent[] = [];
  for (const evt of [...incoming, ...existing]) {
    if (!seen.has(evt.id)) {
      seen.add(evt.id);
      merged.push(evt);
    }
  }
  merged.sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime());
  return merged.slice(0, 100);
}

export function useWebSocket(options: UseWebSocketOptions = {}): UseWebSocketReturn {
  const {
    autoConnect = true,
    organizationId,
    apiKey,
    wsUrl,
    paused = false,
    onConnect,
    onDisconnect,
    onError,
  } = options;

  const [isConnected, setIsConnected] = useState(false);
  const [connectionError, setConnectionError] = useState<string | null>(null);
  const [transport, setTransport] = useState<string | null>(null);
  const [events, setEvents] = useState<LiveEvent[]>([]);

  const socketRef = useRef<Socket | null>(null);
  const pausedRef = useRef(paused);
  const onConnectRef = useRef(onConnect);
  const onDisconnectRef = useRef(onDisconnect);
  const onErrorRef = useRef(onError);

  pausedRef.current = paused;
  onConnectRef.current = onConnect;
  onDisconnectRef.current = onDisconnect;
  onErrorRef.current = onError;

  const pushEvent = useCallback((event: LiveEvent) => {
    if (pausedRef.current) return;
    setEvents((prev) => mergeUniqueEvents([event], prev));
  }, []);

  const refreshHistory = useCallback(async () => {
    try {
      const base = getRuntimeWsUrl(wsUrl).replace(/\/$/, '');
      const res = await fetch(`${base}/api/v1/monitoring/events`, {
        headers: { 'Content-Type': 'application/json' },
      });
      if (!res.ok) return;
      const body = await res.json();
      if (Array.isArray(body?.events)) {
        const normalized = body.events.map((e: any) => normalizeLiveEvent(e));
        setEvents((prev) => mergeUniqueEvents(normalized, prev));
      }
    } catch {
      // Ignore silent snapshot errors; WebSocket remains primary stream
    }
  }, [wsUrl]);

  const connect = useCallback(() => {
    if (socketRef.current) {
      if (socketRef.current.connected) return;
      socketRef.current.removeAllListeners();
      socketRef.current.disconnect();
      socketRef.current = null;
    }

    const url = getRuntimeWsUrl(wsUrl);
    const socket = io(url, {
      path: '/socket.io/',
      transports: ['websocket', 'polling'],
      reconnection: true,
      reconnectionAttempts: 10,
      reconnectionDelay: 1000,
      reconnectionDelayMax: 10000,
      timeout: 20000,
      auth: apiKey || organizationId ? { apiKey, organizationId } : undefined,
    });

    socket.on('connect', () => {
      setIsConnected(true);
      setConnectionError(null);
      setTransport(socket.io.engine?.transport?.name || 'websocket');
      socket.io.engine?.on('upgrade', (upgradedTransport: any) => {
        setTransport(upgradedTransport?.name || 'websocket');
      });
      onConnectRef.current?.();

      if (organizationId) {
        socket.emit('subscribe', organizationId);
      }
    });

    socket.on('disconnect', (reason) => {
      setIsConnected(false);
      setTransport(null);
      onDisconnectRef.current?.();

      if (reason === 'io server disconnect') {
        socket.connect();
      }
    });

    socket.on('connect_error', (error) => {
      const errorMessage = error?.message || 'Failed to connect to monitoring stream';
      setConnectionError(errorMessage);
      onErrorRef.current?.(new Error(errorMessage));
    });

    socket.on('monitoring_history', (payload: { events?: any[] }) => {
      if (Array.isArray(payload?.events)) {
        const normalized = payload.events.map((e) => normalizeLiveEvent(e));
        setEvents((prev) => mergeUniqueEvents(normalized, prev));
      }
    });

    socket.on('threat_detected', (data: any) => {
      pushEvent(normalizeLiveEvent({ ...data, type: 'threat_detected' }, 'threat_detected'));
    });

    socket.on('url_analyzed', (data: any) => {
      pushEvent(
        normalizeLiveEvent(
          {
            ...data,
            type: 'url_analyzed',
            message: data?.message || `URL analyzed: ${data?.url || 'unknown'}`,
          },
          'url_analyzed'
        )
      );
    });

    socket.on('email_analyzed', (data: any) => {
      pushEvent(
        normalizeLiveEvent(
          {
            ...data,
            type: 'email_analyzed',
            message: data?.message || 'Email analyzed',
          },
          'email_analyzed'
        )
      );
    });

    socket.on('blocked', (data: any) => {
      pushEvent(normalizeLiveEvent({ ...data, type: 'blocked' }, 'blocked'));
    });

    socket.on('alert', (data: any) => {
      pushEvent(normalizeLiveEvent({ ...data, type: 'alert' }, 'alert'));
    });

    socket.on('detection', (data: any) => {
      pushEvent(normalizeLiveEvent({ ...data, type: 'detection' }, 'detection'));
    });

    const knownEvents = new Set([
      'connect',
      'disconnect',
      'connect_error',
      'error',
      'monitoring_history',
      'threat_detected',
      'url_analyzed',
      'email_analyzed',
      'blocked',
      'alert',
      'detection',
      'subscribed',
      'unsubscribed',
      'pong',
    ]);

    socket.onAny((eventName, data) => {
      if (!knownEvents.has(eventName) && data && typeof data === 'object') {
        pushEvent(normalizeLiveEvent({ ...data, type: eventName }, 'detection'));
      }
    });

    socketRef.current = socket;
  }, [organizationId, apiKey, wsUrl, pushEvent]);

  const disconnect = useCallback(() => {
    if (socketRef.current) {
      socketRef.current.removeAllListeners();
      socketRef.current.disconnect();
      socketRef.current = null;
      setIsConnected(false);
      setTransport(null);
    }
  }, []);

  const subscribe = useCallback((orgId: string) => {
    if (socketRef.current?.connected) {
      socketRef.current.emit('subscribe', orgId);
    }
  }, []);

  const unsubscribe = useCallback((orgId: string) => {
    if (socketRef.current?.connected) {
      socketRef.current.emit('unsubscribe', orgId);
    }
  }, []);

  const clearEvents = useCallback(() => {
    setEvents([]);
  }, []);

  useEffect(() => {
    refreshHistory();
    if (autoConnect) {
      connect();
    }
    return () => {
      disconnect();
    };
  }, [autoConnect, connect, disconnect, refreshHistory]);

  return {
    socket: socketRef.current,
    isConnected,
    connectionError,
    transport,
    events,
    connect,
    disconnect,
    subscribe,
    unsubscribe,
    clearEvents,
    refreshHistory,
  };
}
