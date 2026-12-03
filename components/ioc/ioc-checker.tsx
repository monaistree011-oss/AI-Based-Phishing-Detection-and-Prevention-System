'use client'

import { useState, useEffect, useCallback } from 'react'
import {
  Search,
  AlertTriangle,
  CheckCircle2,
  ShieldAlert,
  PlusCircle,
  Ban,
  ShieldCheck,
  Info,
} from 'lucide-react'
import { useForm } from 'react-hook-form'
import { zodResolver } from '@hookform/resolvers/zod'
import { z } from 'zod'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { checkIOC, reportIOC, blockIOC, IOCCheckResponse, IOCCheckRequest } from '@/lib/api/ioc'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Spinner } from '@/components/ui/loading'
import { useToast } from '@/hooks/use-toast'

const iocCheckSchema = z.object({
  iocType: z.enum(['url', 'domain', 'ip', 'hash_md5', 'hash_sha1', 'hash_sha256', 'filename', 'email']),
  iocValue: z.string().min(1, 'IOC value is required'),
  enrich: z.boolean().optional(),
})

type IOCCheckFormData = z.infer<typeof iocCheckSchema>

interface IOCCheckerProps {
  initialType?: IOCCheckRequest['iocType']
  initialValue?: string
  onDatabaseUpdated?: () => void
}

const SAMPLE_IOCS: Array<{ label: string; type: IOCCheckRequest['iocType']; value: string }> = [
  { label: 'paypa1-security-verify.tk', type: 'domain', value: 'paypa1-security-verify.tk' },
  { label: 'login-office365-mfa.click URL', type: 'url', value: 'https://login-office365-mfa.click/auth' },
  { label: 'github.com (Clean)', type: 'domain', value: 'github.com' },
  { label: 'evil-verify-login.xyz (Unlisted)', type: 'domain', value: 'evil-verify-login.xyz' },
]

export function IOCChecker({
  initialType,
  initialValue,
  onDatabaseUpdated,
}: IOCCheckerProps = {}) {
  const [result, setResult] = useState<IOCCheckResponse | null>(null)
  const [lastChecked, setLastChecked] = useState<IOCCheckFormData | null>(null)
  const [loading, setLoading] = useState(false)
  const [mutating, setMutating] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const { toast } = useToast()

  const {
    register,
    handleSubmit,
    formState: { errors },
    watch,
    setValue,
  } = useForm<IOCCheckFormData>({
    resolver: zodResolver(iocCheckSchema),
    defaultValues: {
      iocType: initialType || 'domain',
      iocValue: initialValue || '',
      enrich: true,
    },
  })

  const iocType = watch('iocType')
  const enrich = watch('enrich')

  const runCheck = useCallback(async (data: IOCCheckFormData) => {
    try {
      setLoading(true)
      setError(null)
      const response = await checkIOC(
        {
          iocType: data.iocType,
          iocValue: data.iocValue.trim(),
        },
        data.enrich ?? true
      )
      setResult(response)
      setLastChecked(data)
    } catch (err: any) {
      setError(err.message || 'Failed to check IOC')
      setResult(null)
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    if (initialType) {
      setValue('iocType', initialType)
    }
    if (initialValue) {
      setValue('iocValue', initialValue)
      runCheck({
        iocType: initialType || 'domain',
        iocValue: initialValue,
        enrich: true,
      })
    }
  }, [initialType, initialValue, setValue, runCheck])

  const handleSampleClick = (sample: { type: IOCCheckRequest['iocType']; value: string }) => {
    setValue('iocType', sample.type)
    setValue('iocValue', sample.value)
    runCheck({ iocType: sample.type, iocValue: sample.value, enrich: enrich ?? true })
  }

  const handleAddToDatabase = async () => {
    if (!lastChecked || mutating) return
    setMutating(true)
    try {
      const verdict = result?.assessment?.verdict
      const risk = result?.assessment?.riskScore ?? 75
      const severity: 'critical' | 'high' | 'medium' | 'low' =
        risk >= 85 ? 'critical' : verdict === 'malicious' || risk >= 65 ? 'high' : 'medium'

      await reportIOC({
        iocType: lastChecked.iocType,
        iocValue: lastChecked.iocValue.trim(),
        threatType:
          verdict === 'malicious' || verdict === 'suspicious'
            ? 'Detected Phishing / Heuristic Match'
            : 'Analyst Submitted Indicator',
        severity,
        confidence: Math.max(50, Math.min(99, risk)),
        metadata: {
          pattern: result?.assessment?.indicators?.join(', ') || 'Manual IOC Submission',
        },
      })
      toast({
        title: 'Added to IOC Database',
        description: `${lastChecked.iocValue} is now tracked in IOC Management and Malicious Domains.`,
      })
      onDatabaseUpdated?.()
      await runCheck(lastChecked)
    } catch (err: any) {
      toast({
        title: 'Failed to Add IOC',
        description: err?.message || 'Unable to report IOC',
        variant: 'destructive',
      })
    } finally {
      setMutating(false)
    }
  }

  const handleBlockIndicator = async () => {
    if (!lastChecked || mutating) return
    const targetValue = result?.ioc?.iocValue || lastChecked.iocValue.trim()
    setMutating(true)
    try {
      await blockIOC(
        targetValue,
        (result?.ioc?.iocType as IOCCheckRequest['iocType']) || lastChecked.iocType,
        result?.ioc?.threatType || 'SOC Blocklist Enforcement'
      )
      toast({
        title: 'Indicator Blocked',
        description: `${targetValue} has been blocked and recorded in the IOC database.`,
      })
      onDatabaseUpdated?.()
      await runCheck(lastChecked)
    } catch (err: any) {
      toast({
        title: 'Block Failed',
        description: err?.message || 'Unable to block indicator',
        variant: 'destructive',
      })
    } finally {
      setMutating(false)
    }
  }

  const getPlaceholder = () => {
    switch (iocType) {
      case 'domain':
        return 'paypa1-security-verify.tk'
      case 'url':
        return 'https://login-office365-mfa.click/auth'
      case 'ip':
        return '185.220.101.47'
      case 'email':
        return 'hr-benefits-update@amaz0n-portal.top'
      case 'hash_md5':
        return '5d41402abc4b2a76b9719d911017c592'
      case 'hash_sha1':
        return 'aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d'
      case 'hash_sha256':
        return 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
      case 'filename':
        return 'Q4_Payroll_Adjustment_Form.html'
      default:
        return 'Enter IOC value'
    }
  }

  const assessment = result?.assessment

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <Search className="w-5 h-5 text-primary" />
            <CardTitle>Check IOC</CardTitle>
          </div>
          <CardDescription>
            Verify domains, URLs, IPs, emails, or hashes against the IOC database with live heuristic reputation analysis
          </CardDescription>
        </CardHeader>
        <CardContent>
          <form onSubmit={handleSubmit(runCheck)} className="space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="space-y-2">
                <Label htmlFor="iocType">IOC Type</Label>
                <Select
                  value={iocType}
                  onValueChange={(value) => setValue('iocType', value as any)}
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="domain">Domain</SelectItem>
                    <SelectItem value="url">URL</SelectItem>
                    <SelectItem value="ip">IP Address</SelectItem>
                    <SelectItem value="email">Email</SelectItem>
                    <SelectItem value="hash_md5">MD5 Hash</SelectItem>
                    <SelectItem value="hash_sha1">SHA1 Hash</SelectItem>
                    <SelectItem value="hash_sha256">SHA256 Hash</SelectItem>
                    <SelectItem value="filename">Filename</SelectItem>
                  </SelectContent>
                </Select>
              </div>

              <div className="space-y-2">
                <Label htmlFor="iocValue">IOC Value</Label>
                <Input
                  id="iocValue"
                  placeholder={getPlaceholder()}
                  className="font-mono"
                  {...register('iocValue')}
                />
                {errors.iocValue && (
                  <p className="text-sm text-destructive">{errors.iocValue.message}</p>
                )}
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3">
              <label className="inline-flex items-center gap-2 text-sm text-muted-foreground cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={enrich ?? true}
                  onChange={(e) => setValue('enrich', e.target.checked)}
                  className="h-4 w-4 rounded border-border accent-primary"
                />
                <span>Include threat enrichment & live domain heuristics</span>
              </label>

              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-xs text-muted-foreground mr-1">Examples:</span>
                {SAMPLE_IOCS.map((s) => (
                  <button
                    key={s.label}
                    type="button"
                    onClick={() => handleSampleClick(s)}
                    className="rounded-md border border-border bg-muted/50 px-2 py-1 text-[11px] font-mono text-foreground hover:bg-muted transition-colors cursor-pointer"
                  >
                    {s.label}
                  </button>
                ))}
              </div>
            </div>

            {error && (
              <Alert variant="destructive">
                <AlertDescription>{error}</AlertDescription>
              </Alert>
            )}

            <Button type="submit" disabled={loading} className="w-full">
              {loading ? (
                <>
                  <Spinner className="mr-2 h-4 w-4" />
                  Checking...
                </>
              ) : (
                <>
                  <Search className="mr-2 h-4 w-4" />
                  Check IOC
                </>
              )}
            </Button>
          </form>
        </CardContent>
      </Card>

      {result && (
        <Card>
          <CardHeader className="flex flex-row items-center justify-between gap-2 flex-wrap">
            <CardTitle>Check Result</CardTitle>
            <div className="flex items-center gap-2">
              {result.blocked && (
                <Badge variant="destructive" className="gap-1">
                  <Ban className="w-3 h-3" />
                  Blocked
                </Badge>
              )}
              {assessment && (
                <Badge
                  variant="outline"
                  className={
                    assessment.verdict === 'malicious'
                      ? 'bg-red-50 text-red-700 border-red-200'
                      : assessment.verdict === 'suspicious'
                        ? 'bg-amber-50 text-amber-800 border-amber-200'
                        : assessment.verdict === 'clean'
                          ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                          : 'bg-slate-100 text-slate-700 border-slate-200'
                  }
                >
                  Risk Score: {assessment.riskScore}%
                </Badge>
              )}
            </div>
          </CardHeader>
          <CardContent className="space-y-4">
            <Alert
              className={
                result.found || assessment?.verdict === 'malicious'
                  ? 'border-destructive bg-destructive/5'
                  : assessment?.verdict === 'suspicious'
                    ? 'border-amber-300 bg-amber-50/70'
                    : assessment?.verdict === 'clean'
                      ? 'border-emerald-300 bg-emerald-50/70'
                      : 'border-border bg-muted/40'
              }
            >
              <div className="flex items-start gap-3">
                {result.found || assessment?.verdict === 'malicious' ? (
                  <AlertTriangle className="w-5 h-5 text-destructive shrink-0 mt-0.5" />
                ) : assessment?.verdict === 'suspicious' ? (
                  <ShieldAlert className="w-5 h-5 text-amber-600 shrink-0 mt-0.5" />
                ) : assessment?.verdict === 'clean' ? (
                  <ShieldCheck className="w-5 h-5 text-emerald-600 shrink-0 mt-0.5" />
                ) : (
                  <Info className="w-5 h-5 text-sky-600 shrink-0 mt-0.5" />
                )}
                <div className="flex-1 space-y-1">
                  <AlertDescription className="font-semibold text-foreground">
                    {result.found
                      ? 'IOC Found in Database'
                      : assessment?.verdict === 'malicious'
                        ? 'Not in IOC Database — High-Risk Phishing Signals Detected'
                        : assessment?.verdict === 'suspicious'
                          ? 'Not in IOC Database — Suspicious Domain Pattern Detected'
                          : assessment?.verdict === 'clean'
                            ? 'Not in IOC Database — Verified Clean / Low Risk'
                            : 'Not Currently in Threat Database'}
                  </AlertDescription>
                  <AlertDescription className="text-muted-foreground">
                    {assessment?.summary ||
                      (result.found
                        ? 'This indicator has been flagged in our threat intelligence database.'
                        : 'This indicator has no active threat feed match.')}
                  </AlertDescription>
                </div>
              </div>
            </Alert>

            {result.found && result.ioc && (
              <div className="space-y-4">
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 text-sm rounded-lg border border-border p-4 bg-muted/20">
                  <div>
                    <span className="text-muted-foreground text-xs uppercase tracking-wide">Matched Value</span>
                    <p className="font-mono font-medium mt-1 break-all">{result.ioc.iocValue}</p>
                  </div>
                  <div>
                    <span className="text-muted-foreground text-xs uppercase tracking-wide">Type</span>
                    <p className="font-medium mt-1 capitalize">{result.ioc.iocType.replace('_', ' ')}</p>
                  </div>
                  <div>
                    <span className="text-muted-foreground text-xs uppercase tracking-wide">Severity</span>
                    <div className="mt-1">
                      <Badge variant="outline" className="capitalize">
                        {result.ioc.severity}
                      </Badge>
                    </div>
                  </div>
                  <div>
                    <span className="text-muted-foreground text-xs uppercase tracking-wide">Confidence</span>
                    <p className="font-medium mt-1">{result.ioc.confidence ?? 90}%</p>
                  </div>
                </div>

                {result.ioc.threatType && (
                  <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border p-3.5">
                    <div>
                      <span className="text-muted-foreground text-xs uppercase tracking-wide">Threat Type</span>
                      <p className="font-medium text-sm mt-0.5">{result.ioc.threatType}</p>
                    </div>
                    {!result.blocked && (
                      <Button
                        type="button"
                        variant="destructive"
                        size="sm"
                        onClick={handleBlockIndicator}
                        disabled={mutating}
                        className="gap-1.5"
                      >
                        <Ban className="w-3.5 h-3.5" />
                        <span>Block Indicator</span>
                      </Button>
                    )}
                  </div>
                )}
              </div>
            )}

            {!result.found && (
              <div className="space-y-3 rounded-lg border border-border p-4 bg-muted/20">
                {assessment?.normalizedDomain && (
                  <div className="flex items-center justify-between text-sm">
                    <span className="text-muted-foreground">Evaluated Domain:</span>
                    <code className="font-mono font-medium text-foreground">
                      {assessment.normalizedDomain}
                    </code>
                  </div>
                )}

                {assessment && assessment.indicators.length > 0 && (
                  <div className="space-y-1.5">
                    <span className="text-xs font-medium text-muted-foreground uppercase tracking-wide">
                      Detected Heuristic Signals
                    </span>
                    <div className="flex flex-wrap gap-1.5">
                      {assessment.indicators.map((ind) => (
                        <Badge key={ind} variant="secondary" className="font-mono text-xs">
                          {ind}
                        </Badge>
                      ))}
                    </div>
                  </div>
                )}

                <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-border">
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={handleAddToDatabase}
                    disabled={mutating}
                    className="gap-1.5"
                  >
                    <PlusCircle className="w-3.5 h-3.5" />
                    <span>Add to IOC Database</span>
                  </Button>
                  {assessment?.verdict !== 'clean' && (
                    <Button
                      type="button"
                      variant="destructive"
                      size="sm"
                      onClick={handleBlockIndicator}
                      disabled={mutating}
                      className="gap-1.5"
                    >
                      <Ban className="w-3.5 h-3.5" />
                      <span>Block & Track Domain</span>
                    </Button>
                  )}
                </div>
              </div>
            )}

            {result.enrichment && (
              <div className="pt-2 border-t border-border">
                <h4 className="font-semibold text-sm mb-2 flex items-center gap-1.5">
                  <CheckCircle2 className="w-4 h-4 text-primary" />
                  Enrichment & Domain Metadata
                </h4>
                <pre className="p-3 bg-muted/50 rounded-lg text-xs overflow-auto font-mono">
                  {JSON.stringify(result.enrichment, null, 2)}
                </pre>
              </div>
            )}
          </CardContent>
        </Card>
      )}
    </div>
  )
}
