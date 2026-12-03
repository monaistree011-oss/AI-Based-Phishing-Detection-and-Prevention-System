'use client'

import { useState, useEffect, useCallback, useMemo } from 'react'
import Link from 'next/link'
import {
  Database,
  Globe,
  AlertTriangle,
  Search,
  RefreshCw,
  ShieldBan,
  CheckCircle2,
  Plus,
  ExternalLink,
} from 'lucide-react'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { Badge } from '@/components/ui/badge'
import { Input } from '@/components/ui/input'
import { Button } from '@/components/ui/button'
import {
  getMaliciousDomains,
  getThreatPatterns,
  getIOCs,
  getThreatIntelligenceSummary,
} from '@/lib/api/threat-intel'
import { blockIOC, reportIOC } from '@/lib/api/ioc'
import { MaliciousDomain, ThreatPattern, IOC, ThreatIntelligenceSummary } from '@/lib/types/api'
import { TableSkeleton, Spinner } from '@/components/ui/loading'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { ErrorBoundary } from '@/components/error-boundary'
import { useToast } from '@/hooks/use-toast'

type DomainFilter = 'all' | 'Malicious' | 'Suspicious' | 'blocked'

export default function ThreatIntelligence() {
  const [maliciousDomains, setMaliciousDomains] = useState<MaliciousDomain[]>([])
  const [threatPatterns, setThreatPatterns] = useState<ThreatPattern[]>([])
  const [ioCs, setIOCs] = useState<IOC[]>([])
  const [summary, setSummary] = useState<ThreatIntelligenceSummary | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [blockedIOCs, setBlockedIOCs] = useState<Record<string, boolean>>({})
  const [blockingTarget, setBlockingTarget] = useState<string | null>(null)

  const [domainSearch, setDomainSearch] = useState('')
  const [domainFilter, setDomainFilter] = useState<DomainFilter>('all')
  const [showAddDomain, setShowAddDomain] = useState(false)
  const [newDomain, setNewDomain] = useState('')
  const [newThreatType, setNewThreatType] = useState('')
  const [addingDomain, setAddingDomain] = useState(false)

  const { toast } = useToast()

  const fetchData = useCallback(async () => {
    try {
      setLoading(true)
      setError(null)
      const [domains, patterns, iocs, summaryData] = await Promise.all([
        getMaliciousDomains(100, 0),
        getThreatPatterns(20),
        getIOCs(100, 0),
        getThreatIntelligenceSummary(),
      ])
      setMaliciousDomains(domains)
      setThreatPatterns(patterns)
      setIOCs(iocs)
      setSummary(summaryData)
    } catch (err: any) {
      setError(err?.message || 'Failed to load threat intelligence data')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    fetchData()
    const interval = setInterval(fetchData, 60000)
    return () => clearInterval(interval)
  }, [fetchData])

  const handleBlockIOC = async (value: string, type?: 'domain' | 'url' | 'email', threatType?: string) => {
    setBlockingTarget(value)
    try {
      await blockIOC(value, type, threatType)
      setBlockedIOCs((prev) => ({ ...prev, [value]: true }))
      setMaliciousDomains((prev) =>
        prev.map((d) => (d.domain === value ? { ...d, blocked: true } : d))
      )
      toast({
        title: 'Domain / IOC Blocked',
        description: `${value} has been blocked and persisted to the threat prevention blocklist.`,
      })
    } catch (err: any) {
      toast({
        title: 'Block Failed',
        description: err?.message || 'Unable to block indicator',
        variant: 'destructive',
      })
    } finally {
      setBlockingTarget(null)
    }
  }

  const handleAddDomain = async (e: React.FormEvent) => {
    e.preventDefault()
    const cleaned = newDomain.trim().replace(/^https?:\/\//i, '').split('/')[0]
    if (!cleaned || !cleaned.includes('.')) {
      toast({
        title: 'Invalid Domain',
        description: 'Please enter a valid domain name (e.g. suspicious-login.tk).',
        variant: 'destructive',
      })
      return
    }

    setAddingDomain(true)
    try {
      await reportIOC({
        iocType: 'domain',
        iocValue: cleaned,
        threatType: newThreatType.trim() || 'Reported Phishing Domain',
        severity: 'high',
        confidence: 90,
      })
      setNewDomain('')
      setNewThreatType('')
      setShowAddDomain(false)
      toast({
        title: 'Domain Added',
        description: `${cleaned} has been added to Malicious Domains and IOC Management.`,
      })
      await fetchData()
    } catch (err: any) {
      toast({
        title: 'Failed to Add Domain',
        description: err?.message || 'Unable to save domain',
        variant: 'destructive',
      })
    } finally {
      setAddingDomain(false)
    }
  }

  const domainCounts = useMemo(() => {
    let malicious = 0
    let suspicious = 0
    let blocked = 0
    for (const d of maliciousDomains) {
      if (d.reputation === 'Malicious') malicious += 1
      else if (d.reputation === 'Suspicious') suspicious += 1
      if (d.blocked || blockedIOCs[d.domain]) blocked += 1
    }
    return {
      all: maliciousDomains.length,
      Malicious: malicious,
      Suspicious: suspicious,
      blocked,
    }
  }, [maliciousDomains, blockedIOCs])

  const filteredDomains = useMemo(() => {
    const q = domainSearch.trim().toLowerCase()
    return maliciousDomains.filter((item) => {
      const isBlocked = Boolean(item.blocked || blockedIOCs[item.domain])
      if (domainFilter === 'Malicious' && item.reputation !== 'Malicious') return false
      if (domainFilter === 'Suspicious' && item.reputation !== 'Suspicious') return false
      if (domainFilter === 'blocked' && !isBlocked) return false
      if (!q) return true
      return (
        item.domain.toLowerCase().includes(q) ||
        (item.threatType || '').toLowerCase().includes(q) ||
        (item.pattern || '').toLowerCase().includes(q)
      )
    })
  }, [maliciousDomains, blockedIOCs, domainFilter, domainSearch])

  return (
    <ErrorBoundary>
      <div className="p-6 space-y-6">
        {/* Header */}
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
          <div>
            <h1 className="text-3xl font-bold text-foreground">Threat Intelligence</h1>
            <p className="text-muted-foreground mt-1">
              Integrated threat feeds, malicious domain watchlist, and indicators of compromise
            </p>
          </div>
          <div className="flex items-center gap-2">
            <Button type="button" variant="outline" size="sm" onClick={fetchData} className="gap-1.5">
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              <span>Refresh</span>
            </Button>
            <Link
              href="/iocs?tab=check"
              className="inline-flex items-center gap-1.5 rounded-md bg-primary px-3 py-1.5 text-xs font-semibold text-primary-foreground hover:opacity-90 transition-opacity"
            >
              <Search className="w-3.5 h-3.5" />
              <span>IOC Checker</span>
            </Link>
          </div>
        </div>

        {/* Tabs */}
        <Tabs defaultValue="domains" className="w-full">
          <TabsList className="grid w-full grid-cols-3 bg-muted">
            <TabsTrigger value="domains" className="gap-2">
              <Globe className="w-4 h-4" />
              Malicious Domains ({maliciousDomains.length})
            </TabsTrigger>
            <TabsTrigger value="patterns" className="gap-2">
              <AlertTriangle className="w-4 h-4" />
              Threat Patterns
            </TabsTrigger>
            <TabsTrigger value="iocs" className="gap-2">
              <Database className="w-4 h-4" />
              IOCs ({ioCs.length})
            </TabsTrigger>
          </TabsList>

          {/* Malicious Domains Tab */}
          <TabsContent value="domains" className="space-y-4">
            <div className="bg-card rounded-lg border border-border p-6 space-y-4">
              <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
                <div>
                  <h3 className="text-lg font-semibold text-foreground">
                    Malicious & Tracked Domains
                  </h3>
                  <p className="text-xs text-muted-foreground mt-0.5">
                    Synced from threat feeds, IOC reports, and live multimodal phishing detections
                  </p>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={() => setShowAddDomain((v) => !v)}
                    className="gap-1.5"
                  >
                    <Plus className="w-3.5 h-3.5" />
                    <span>Add Domain</span>
                  </Button>
                </div>
              </div>

              {showAddDomain && (
                <form
                  onSubmit={handleAddDomain}
                  className="grid grid-cols-1 md:grid-cols-3 gap-3 rounded-lg border border-border bg-muted/40 p-4"
                >
                  <Input
                    value={newDomain}
                    onChange={(e) => setNewDomain(e.target.value)}
                    placeholder="suspicious-brand-verify.tk"
                    className="font-mono bg-background"
                  />
                  <Input
                    value={newThreatType}
                    onChange={(e) => setNewThreatType(e.target.value)}
                    placeholder="Threat type (e.g. Brand Impersonation)"
                    className="bg-background"
                  />
                  <div className="flex items-center gap-2">
                    <Button type="submit" disabled={addingDomain} className="flex-1">
                      {addingDomain ? 'Adding...' : 'Save to Watchlist'}
                    </Button>
                    <Button
                      type="button"
                      variant="ghost"
                      onClick={() => setShowAddDomain(false)}
                    >
                      Cancel
                    </Button>
                  </div>
                </form>
              )}

              {/* Search & Reputation Filter Bar */}
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div className="relative flex-1 max-w-md">
                  <Search className="w-4 h-4 text-muted-foreground absolute left-3 top-1/2 -translate-y-1/2" />
                  <Input
                    value={domainSearch}
                    onChange={(e) => setDomainSearch(e.target.value)}
                    placeholder="Filter domains, threat types, or patterns..."
                    className="pl-9"
                  />
                </div>

                <div className="flex flex-wrap items-center gap-1.5">
                  {(
                    [
                      { id: 'all', label: 'All', count: domainCounts.all },
                      { id: 'Malicious', label: 'Malicious', count: domainCounts.Malicious },
                      { id: 'Suspicious', label: 'Suspicious', count: domainCounts.Suspicious },
                      { id: 'blocked', label: 'Blocked', count: domainCounts.blocked },
                    ] as const
                  ).map((f) => {
                    const active = domainFilter === f.id
                    return (
                      <button
                        key={f.id}
                        type="button"
                        onClick={() => setDomainFilter(f.id)}
                        className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer ${
                          active
                            ? 'bg-primary text-primary-foreground border-primary'
                            : 'bg-background text-muted-foreground border-border hover:text-foreground hover:bg-muted/50'
                        }`}
                      >
                        <span>{f.label}</span>
                        <span
                          className={`rounded px-1 text-[10px] font-semibold ${
                            active ? 'bg-white/20 text-white' : 'bg-muted text-foreground'
                          }`}
                        >
                          {f.count}
                        </span>
                      </button>
                    )
                  })}
                </div>
              </div>

              {loading ? (
                <TableSkeleton rows={4} />
              ) : filteredDomains.length === 0 ? (
                <p className="text-sm text-muted-foreground py-6 text-center">
                  No domains match your current filter.
                </p>
              ) : (
                <div className="space-y-3">
                  {filteredDomains.map((item) => {
                    const isBlocked = Boolean(item.blocked || blockedIOCs[item.domain])
                    return (
                      <div
                        key={item.domain}
                        className="p-4 bg-muted/40 rounded-lg border border-border flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3"
                      >
                        <div className="space-y-1.5 min-w-0">
                          <div className="flex flex-wrap items-center gap-2">
                            <code className="text-sm font-mono font-semibold text-foreground break-all">
                              {item.domain}
                            </code>
                            <Badge
                              variant="outline"
                              className={
                                item.reputation === 'Malicious'
                                  ? 'bg-destructive/15 text-destructive border-destructive/30'
                                  : 'bg-amber-50 text-amber-800 border-amber-200'
                              }
                            >
                              {item.reputation}
                            </Badge>
                            {item.severity && (
                              <Badge variant="secondary" className="capitalize text-[11px]">
                                {item.severity}
                                {item.confidence ? ` · ${item.confidence}%` : ''}
                              </Badge>
                            )}
                            {isBlocked && (
                              <Badge variant="outline" className="bg-emerald-50 text-emerald-700 border-emerald-200 gap-1">
                                <CheckCircle2 className="w-3 h-3" />
                                Blocked
                              </Badge>
                            )}
                          </div>

                          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground">
                            {item.threatType && (
                              <span className="font-medium text-foreground/80">{item.threatType}</span>
                            )}
                            {item.pattern && <span>Pattern: {item.pattern}</span>}
                            <span>
                              {item.reports} {item.reports === 1 ? 'report' : 'reports'} from threat feeds
                            </span>
                            {item.lastSeen && (
                              <span>Last seen {new Date(item.lastSeen).toLocaleDateString()}</span>
                            )}
                          </div>
                        </div>

                        <div className="flex items-center gap-2 shrink-0">
                          <Link
                            href={`/iocs?tab=check&type=domain&value=${encodeURIComponent(item.domain)}`}
                            className="inline-flex items-center gap-1 rounded-md border border-border bg-background px-2.5 py-1.5 text-xs font-medium text-foreground hover:bg-muted transition-colors"
                          >
                            <span>Inspect</span>
                            <ExternalLink className="w-3 h-3" />
                          </Link>
                          <Button
                            type="button"
                            size="sm"
                            variant={isBlocked ? 'outline' : 'destructive'}
                            disabled={isBlocked || blockingTarget === item.domain}
                            onClick={() => handleBlockIOC(item.domain, 'domain', item.threatType)}
                            className="gap-1.5 text-xs"
                          >
                            <ShieldBan className="w-3.5 h-3.5" />
                            <span>{isBlocked ? 'Blocked' : 'Block'}</span>
                          </Button>
                        </div>
                      </div>
                    )
                  })}
                </div>
              )}
            </div>
          </TabsContent>

          {/* Threat Patterns Tab */}
          <TabsContent value="patterns" className="space-y-4">
            <div className="bg-card rounded-lg border border-border p-6">
              <h3 className="text-lg font-semibold text-foreground mb-4">Common Attack Patterns</h3>
              {loading ? (
                <TableSkeleton rows={4} />
              ) : threatPatterns.length === 0 ? (
                <p className="text-sm text-muted-foreground">No threat patterns found</p>
              ) : (
                <div className="space-y-3">
                  {threatPatterns.map((pattern) => (
                    <div
                      key={pattern.pattern}
                      className="p-4 bg-muted/50 rounded-lg border border-border hover:border-primary/50 transition-colors"
                    >
                      <div className="flex items-center justify-between mb-2">
                        <p className="text-sm font-medium text-foreground">{pattern.pattern}</p>
                        <span className="text-xs font-semibold text-accent bg-accent/20 px-2 py-1 rounded">
                          {pattern.incidents} incidents
                        </span>
                      </div>
                      <div className="w-full h-1 bg-border rounded-full overflow-hidden">
                        <div
                          className="h-full bg-gradient-to-r from-primary to-accent"
                          style={{
                            width: `${Math.min(100, (pattern.incidents / 1240) * 100)}%`,
                          }}
                        />
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </TabsContent>

          {/* IOCs Tab */}
          <TabsContent value="iocs" className="space-y-4">
            <div className="bg-card rounded-lg border border-border overflow-hidden">
              <table className="w-full">
                <thead className="bg-muted/50 border-b border-border">
                  <tr>
                    <th className="px-6 py-3 text-left text-xs font-semibold text-muted-foreground">
                      Indicator
                    </th>
                    <th className="px-6 py-3 text-left text-xs font-semibold text-muted-foreground">
                      Type
                    </th>
                    <th className="px-6 py-3 text-left text-xs font-semibold text-muted-foreground">
                      Sources
                    </th>
                    <th className="px-6 py-3 text-left text-xs font-semibold text-muted-foreground">
                      Action
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {loading ? (
                    Array.from({ length: 5 }).map((_, i) => (
                      <tr key={i} className="border-b border-border">
                        <td className="px-6 py-4"><div className="h-4 w-32 bg-muted animate-pulse rounded" /></td>
                        <td className="px-6 py-4"><div className="h-6 w-20 bg-muted animate-pulse rounded" /></td>
                        <td className="px-6 py-4"><div className="h-4 w-16 bg-muted animate-pulse rounded" /></td>
                        <td className="px-6 py-4"><div className="h-4 w-12 bg-muted animate-pulse rounded" /></td>
                      </tr>
                    ))
                  ) : ioCs.length === 0 ? (
                    <tr>
                      <td colSpan={4} className="px-6 py-8 text-center text-sm text-muted-foreground">
                        No IOCs found
                      </td>
                    </tr>
                  ) : (
                    ioCs.map((ioc) => (
                      <tr key={ioc.value} className="border-b border-border hover:bg-muted/50 transition-colors">
                        <td className="px-6 py-4">
                          <code className="text-sm font-mono text-foreground break-all">{ioc.value}</code>
                        </td>
                        <td className="px-6 py-4">
                          <Badge variant="secondary">{ioc.type}</Badge>
                        </td>
                        <td className="px-6 py-4">
                          <span className="text-sm text-muted-foreground">{ioc.sources} sources</span>
                        </td>
                        <td className="px-6 py-4">
                          <button
                            type="button"
                            onClick={() => handleBlockIOC(ioc.value)}
                            disabled={!!blockedIOCs[ioc.value] || blockingTarget === ioc.value}
                            className="text-xs font-semibold text-primary hover:text-primary/80 transition-colors disabled:opacity-50 cursor-pointer"
                          >
                            {blockedIOCs[ioc.value] ? 'Blocked' : 'Block'}
                          </button>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </TabsContent>
        </Tabs>

        {error && (
          <Alert variant="destructive">
            <AlertDescription className="flex items-center justify-between gap-2 flex-wrap">
              <span>{error}</span>
              <Button type="button" variant="outline" size="sm" onClick={fetchData} className="bg-background text-foreground">
                Retry
              </Button>
            </AlertDescription>
          </Alert>
        )}

        {/* Intelligence Summary */}
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
          <div className="bg-card rounded-lg border border-border p-6">
            <h4 className="text-sm font-semibold text-muted-foreground mb-2">Known Threats</h4>
            {loading ? (
              <Spinner className="my-4" />
            ) : (
              <>
                <p className="text-3xl font-bold text-foreground">
                  {summary ? (summary.knownThreats / 1000).toFixed(1) + 'K' : '0'}
                </p>
                <p className="text-xs text-muted-foreground mt-2">Active monitoring</p>
              </>
            )}
          </div>
          <div className="bg-card rounded-lg border border-border p-6">
            <h4 className="text-sm font-semibold text-muted-foreground mb-2">Feed Integrations</h4>
            {loading ? (
              <Spinner className="my-4" />
            ) : (
              <>
                <p className="text-3xl font-bold text-foreground">{summary?.feedIntegrations || 0}</p>
                <p className="text-xs text-muted-foreground mt-2">Real-time updates</p>
              </>
            )}
          </div>
          <div className="bg-card rounded-lg border border-border p-6">
            <h4 className="text-sm font-semibold text-muted-foreground mb-2">Zero-Day Detection</h4>
            {loading ? (
              <Spinner className="my-4" />
            ) : (
              <>
                <p className="text-3xl font-bold text-foreground">{summary?.zeroDayDetection || 0}%</p>
                <p className="text-xs text-muted-foreground mt-2">Success rate</p>
              </>
            )}
          </div>
          <div className="bg-card rounded-lg border border-border p-6">
            <h4 className="text-sm font-semibold text-muted-foreground mb-2">Last Updated</h4>
            {loading ? (
              <Spinner className="my-4" />
            ) : (
              <>
                <p className="text-sm font-semibold text-foreground">
                  {summary?.lastUpdated ? new Date(summary.lastUpdated).toLocaleTimeString() : 'Never'}
                </p>
                <p className="text-xs text-muted-foreground mt-2">Feeds synchronized</p>
              </>
            )}
          </div>
        </div>
      </div>
    </ErrorBoundary>
  )
}
