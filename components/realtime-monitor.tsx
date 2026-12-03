'use client'

import { useState, useEffect, useMemo } from 'react'
import Link from 'next/link'
import {
  Activity,
  Zap,
  AlertCircle,
  Eye,
  Wifi,
  WifiOff,
  Pause,
  Play,
  RefreshCw,
  Trash2,
  ShieldAlert,
  Radio,
} from 'lucide-react'
import { useWebSocket, getRuntimeWsUrl } from '@/hooks/use-websocket'
import { LiveEvent } from '@/lib/types/api'
import { Spinner } from '@/components/ui/loading'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { ErrorBoundary } from '@/components/error-boundary'

type EventFilter = 'all' | 'alert' | 'blocked' | 'detection'

function normalizeCategory(type: LiveEvent['type']): 'alert' | 'blocked' | 'detection' {
  if (type === 'blocked') return 'blocked'
  if (type === 'threat_detected' || type === 'alert') return 'alert'
  return 'detection'
}

function formatEventLabel(type: LiveEvent['type']): string {
  switch (type) {
    case 'blocked':
      return 'Blocked'
    case 'threat_detected':
      return 'Threat Detected'
    case 'alert':
      return 'Security Alert'
    case 'url_analyzed':
      return 'URL Analyzed'
    case 'email_analyzed':
      return 'Email Analyzed'
    default:
      return 'Detection'
  }
}

function formatRelativeTime(ts: Date | string, nowMs: number): string {
  const date = ts instanceof Date ? ts : new Date(ts)
  const diffSec = Math.max(0, Math.round((nowMs - date.getTime()) / 1000))
  if (diffSec < 5) return 'Just now'
  if (diffSec < 60) return `${diffSec}s ago`
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`
  return `${Math.floor(diffSec / 3600)}h ago`
}

export default function RealtimeMonitor() {
  const [paused, setPaused] = useState(false)
  const [filter, setFilter] = useState<EventFilter>('all')
  const [probing, setProbing] = useState(false)
  const [nowMs, setNowMs] = useState(() => Date.now())

  const {
    isConnected,
    connectionError,
    transport,
    events,
    connect,
    clearEvents,
    refreshHistory,
  } = useWebSocket({
    autoConnect: true,
    paused,
  })

  // Keep relative timestamps accurate in real time
  useEffect(() => {
    const timer = setInterval(() => {
      setNowMs(Date.now())
    }, 5000)
    return () => clearInterval(timer)
  }, [])

  const categorizedEvents = useMemo(
    () =>
      events.map((event) => ({
        ...event,
        category: normalizeCategory(event.type),
        label: formatEventLabel(event.type),
      })),
    [events]
  )

  const counts = useMemo(() => {
    let alert = 0
    let blocked = 0
    let detection = 0
    for (const evt of categorizedEvents) {
      if (evt.category === 'alert') alert += 1
      else if (evt.category === 'blocked') blocked += 1
      else detection += 1
    }
    return {
      all: categorizedEvents.length,
      alert,
      blocked,
      detection,
    }
  }, [categorizedEvents])

  const filteredEvents = useMemo(() => {
    if (filter === 'all') return categorizedEvents
    return categorizedEvents.filter((e) => e.category === filter)
  }, [categorizedEvents, filter])

  const handleRunLiveProbe = async () => {
    if (probing) return
    setProbing(true)
    try {
      const base = getRuntimeWsUrl().replace(/\/$/, '')
      await fetch(`${base}/api/v1/monitoring/probe`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
      })
      if (!isConnected) {
        await refreshHistory()
      }
    } catch (err) {
      console.error('Failed to trigger live monitoring probe:', err)
    } finally {
      setProbing(false)
    }
  }

  const getEventStyle = (category: 'alert' | 'blocked' | 'detection') => {
    switch (category) {
      case 'blocked':
        return 'border-red-200 bg-red-50/50 dark:border-red-900/50 dark:bg-red-950/20'
      case 'alert':
        return 'border-amber-200 bg-amber-50/60 dark:border-amber-900/50 dark:bg-amber-950/20'
      default:
        return 'border-border bg-muted/30'
    }
  }

  const getEventBadgeStyle = (category: 'alert' | 'blocked' | 'detection') => {
    switch (category) {
      case 'blocked':
        return 'bg-red-100 text-red-700 border-red-200 dark:bg-red-900/40 dark:text-red-300 dark:border-red-800'
      case 'alert':
        return 'bg-amber-100 text-amber-800 border-amber-200 dark:bg-amber-900/40 dark:text-amber-300 dark:border-amber-800'
      default:
        return 'bg-sky-100 text-sky-700 border-sky-200 dark:bg-sky-900/40 dark:text-sky-300 dark:border-sky-800'
    }
  }

  const getEventIcon = (category: 'alert' | 'blocked' | 'detection') => {
    switch (category) {
      case 'blocked':
        return <Zap className="w-4 h-4 text-red-600 shrink-0" />
      case 'alert':
        return <AlertCircle className="w-4 h-4 text-amber-600 shrink-0" />
      default:
        return <Eye className="w-4 h-4 text-sky-600 shrink-0" />
    }
  }

  return (
    <ErrorBoundary>
      <div className="p-6 space-y-6 max-w-6xl mx-auto">
        {/* Header & Live Actions */}
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
          <div>
            <h1 className="text-3xl font-bold text-foreground flex items-center gap-2.5">
              <Activity className="w-8 h-8 text-primary" />
              Real-Time Monitoring
            </h1>
            <p className="text-muted-foreground mt-1">
              Live WebSocket stream of multimodal scans, blocked threats, and IOC alerts
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => setPaused((p) => !p)}
              className="gap-1.5"
            >
              {paused ? <Play className="w-3.5 h-3.5" /> : <Pause className="w-3.5 h-3.5" />}
              <span>{paused ? 'Resume' : 'Pause'}</span>
            </Button>

            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={handleRunLiveProbe}
              disabled={probing}
              className="gap-1.5"
            >
              <Radio className={`w-3.5 h-3.5 ${probing ? 'animate-pulse text-primary' : ''}`} />
              <span>{probing ? 'Probing...' : 'Test Stream'}</span>
            </Button>

            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={clearEvents}
              disabled={events.length === 0}
              className="gap-1.5"
            >
              <Trash2 className="w-3.5 h-3.5" />
              <span>Clear</span>
            </Button>

            <Link
              href="/detection"
              className="inline-flex items-center gap-1.5 rounded-md bg-primary px-3 py-1.5 text-xs font-semibold text-primary-foreground hover:opacity-90 transition-opacity"
            >
              <ShieldAlert className="w-3.5 h-3.5" />
              <span>Run Detection</span>
            </Link>
          </div>
        </div>

        {/* Status Indicator */}
        <div className="bg-card rounded-xl border border-border p-5 sm:p-6">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-center gap-3.5">
              <div
                className={`flex h-10 w-10 items-center justify-center rounded-xl border ${
                  isConnected
                    ? 'bg-emerald-50 border-emerald-200 text-emerald-600 dark:bg-emerald-950/40 dark:border-emerald-800'
                    : 'bg-red-50 border-red-200 text-destructive dark:bg-red-950/40 dark:border-red-800'
                }`}
              >
                {isConnected ? <Wifi className="w-5 h-5" /> : <WifiOff className="w-5 h-5" />}
              </div>
              <div>
                <div className="flex items-center gap-2">
                  <h3 className="text-base sm:text-lg font-semibold text-foreground">
                    Stream Status
                  </h3>
                  <span
                    className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-[11px] font-semibold ${
                      paused
                        ? 'bg-amber-50 text-amber-700 border-amber-200'
                        : isConnected
                          ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                          : 'bg-red-50 text-red-700 border-red-200'
                    }`}
                  >
                    <span
                      className={`h-1.5 w-1.5 rounded-full ${
                        paused
                          ? 'bg-amber-500'
                          : isConnected
                            ? 'bg-emerald-500 animate-pulse'
                            : 'bg-red-500'
                      }`}
                    />
                    {paused ? 'Paused' : isConnected ? 'Live' : 'Disconnected'}
                  </span>
                  {isConnected && transport && (
                    <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground uppercase">
                      {transport}
                    </span>
                  )}
                </div>
                <p className="text-sm text-muted-foreground mt-0.5">
                  {paused
                    ? 'Stream paused locally — incoming alerts are held until resumed'
                    : isConnected
                      ? 'Connected to real-time detection and IOC telemetry pipeline'
                      : connectionError || 'Connecting to monitoring stream...'}
                </p>
              </div>
            </div>

            <div className="flex items-center gap-4">
              {!isConnected && (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => {
                    connect()
                    refreshHistory()
                  }}
                  className="gap-1.5"
                >
                  <RefreshCw className="w-3.5 h-3.5" />
                  <span>Reconnect</span>
                </Button>
              )}
              <div className="text-right">
                <p className="text-2xl font-bold text-foreground">{events.length}</p>
                <p className="text-xs text-muted-foreground">events captured</p>
              </div>
            </div>
          </div>

          {!isConnected && (
            <Alert className="mt-4" variant="destructive">
              <AlertDescription className="flex items-center justify-between gap-2 flex-wrap">
                <span>
                  {connectionError
                    ? `Monitoring stream reconnecting (${connectionError}).`
                    : 'Establishing WebSocket connection to monitoring stream...'}
                </span>
              </AlertDescription>
            </Alert>
          )}
        </div>

        {/* Network Statistics */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div className="bg-card rounded-xl border border-border p-5">
            <h4 className="text-sm font-medium text-muted-foreground mb-1.5">Events Received</h4>
            <p className="text-3xl font-bold text-foreground">{events.length}</p>
            <p className="text-xs text-muted-foreground mt-1.5">Live session & recent threats</p>
          </div>
          <div className="bg-card rounded-xl border border-border p-5">
            <h4 className="text-sm font-medium text-muted-foreground mb-1.5">Connection Status</h4>
            <p className={`text-3xl font-bold ${isConnected ? 'text-emerald-600' : 'text-destructive'}`}>
              {isConnected ? 'Connected' : 'Reconnecting'}
            </p>
            <p className="text-xs text-muted-foreground mt-1.5">
              {isConnected ? `Transport: ${transport || 'websocket'}` : 'Auto-retry active'}
            </p>
          </div>
          <div className="bg-card rounded-xl border border-border p-5">
            <h4 className="text-sm font-medium text-muted-foreground mb-1.5">Threats Flagged</h4>
            <p className="text-3xl font-bold text-foreground">
              {counts.alert + counts.blocked}
            </p>
            <p className="text-xs text-muted-foreground mt-1.5">
              {counts.blocked} blocked · {counts.alert} alerts
            </p>
          </div>
        </div>

        {/* Events Log */}
        <div className="bg-card rounded-xl border border-border p-5 sm:p-6">
          <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 mb-4">
            <h3 className="text-lg font-semibold text-foreground">Event Stream</h3>

            <div className="flex flex-wrap items-center gap-1.5">
              {(
                [
                  { id: 'all', label: 'All', count: counts.all },
                  { id: 'alert', label: 'Alerts', count: counts.alert },
                  { id: 'blocked', label: 'Blocked', count: counts.blocked },
                  { id: 'detection', label: 'Detections', count: counts.detection },
                ] as const
              ).map((tab) => {
                const active = filter === tab.id
                return (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => setFilter(tab.id)}
                    className={`inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-xs font-medium border transition-colors cursor-pointer ${
                      active
                        ? 'bg-primary text-primary-foreground border-primary'
                        : 'bg-background text-muted-foreground border-border hover:text-foreground hover:bg-muted/50'
                    }`}
                  >
                    <span>{tab.label}</span>
                    <span
                      className={`rounded px-1 text-[10px] font-semibold ${
                        active ? 'bg-white/20 text-white' : 'bg-muted text-foreground'
                      }`}
                    >
                      {tab.count}
                    </span>
                  </button>
                )
              })}
            </div>
          </div>

          {filteredEvents.length === 0 && !isConnected ? (
            <div className="flex items-center justify-center py-12">
              <div className="text-center">
                <Spinner className="mb-4" />
                <p className="text-sm text-muted-foreground">Connecting to event stream...</p>
              </div>
            </div>
          ) : filteredEvents.length === 0 ? (
            <div className="text-center py-12 space-y-2">
              <p className="text-sm text-muted-foreground">
                {events.length === 0
                  ? 'No events captured yet. Run a scan or click Test Stream to verify live telemetry.'
                  : `No ${filter} events in the current stream.`}
              </p>
            </div>
          ) : (
            <div className="space-y-2.5 max-h-[560px] overflow-y-auto pr-1">
              {filteredEvents.map((event) => (
                <div
                  key={event.id}
                  className={`p-3.5 sm:p-4 rounded-xl border transition-all ${getEventStyle(event.category)}`}
                >
                  <div className="flex items-start gap-3">
                    <div className="mt-0.5">{getEventIcon(event.category)}</div>
                    <div className="flex-1 min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span
                          className={`inline-flex items-center rounded border px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide ${getEventBadgeStyle(event.category)}`}
                        >
                          {event.label}
                        </span>
                        {event.data?.severity && (
                          <span className="text-[11px] font-medium text-muted-foreground uppercase">
                            {String(event.data.severity)}
                          </span>
                        )}
                      </div>
                      <p className="text-sm text-foreground mt-1.5 break-words">{event.message}</p>
                    </div>
                    <div className="text-xs text-muted-foreground whitespace-nowrap ml-2 shrink-0">
                      {formatRelativeTime(event.timestamp, nowMs)}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </ErrorBoundary>
  )
}
