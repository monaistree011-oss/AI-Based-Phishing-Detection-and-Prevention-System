'use client';

import React, { useEffect, useRef, useState } from 'react';
import { motion, AnimatePresence } from 'motion/react';
import {
  AlertTriangle,
  Bot,
  Check,
  ChevronDown,
  Clock,
  Code,
  Copy,
  FileText,
  Link2,
  Loader2,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  Trash2,
} from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { cn } from '@/lib/utils';
import { SendMatrixIcon } from './send-matrix-icon';
import type { MultimodalAnalyzeResult, MultimodalMode } from '@/lib/types/api';

interface MultimodalResultsProps {
  data: MultimodalAnalyzeResult | null;
  error: string | null;
  loading: boolean;
  mode: MultimodalMode;
  onClear: () => void;
  onRetry?: () => void;
}

const MODE_DISPLAY: Record<string, string> = {
  text: 'Text Message',
  sms: 'SMS / Smishing',
  emails: 'Email',
  email: 'Email',
  urls: 'URL',
  url: 'URL',
  script: 'Script / Code',
  images: 'Image / Screenshot',
  image: 'Image / Screenshot',
  fusion: 'Multimodal',
  chat: 'Chat',
};

function cleanMarkdown(text?: string) {
  if (!text) return '';
  return text
    .replace(/\*\*(.*?)\*\*/g, '$1')
    .replace(/\*(.*?)\*/g, '$1')
    .replace(/`(.*?)`/g, '$1')
    .replace(/\[([^\]]+)\]\([^)]+\)/g, '$1')
    .replace(/^\s*[-*+]\s+/gm, '• ')
    .replace(/^\s*\d+\.\s+/gm, '• ')
    .replace(/^\s*#{1,6}\s+/gm, '')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

function getConfidenceColor(name: string) {
  switch (name.toLowerCase()) {
    case 'phishing':
      return 'bg-red-500';
    case 'benign':
      return 'bg-emerald-500';
    case 'malware':
      return 'bg-purple-500';
    default:
      return 'bg-gray-500';
  }
}

function ConfidenceBar({
  className,
  value,
  index,
}: {
  className: string;
  value: number;
  index: number;
}) {
  const pct = (Math.max(0, Math.min(1, value)) * 100).toFixed(1);
  const label = className.charAt(0).toUpperCase() + className.slice(1);
  return (
    <motion.div
      initial={{ opacity: 0, x: -10 }}
      animate={{ opacity: 1, x: 0 }}
      transition={{ delay: index * 0.08 }}
      className="space-y-1.5"
    >
      <div className="flex items-center justify-between text-sm">
        <span className="font-medium text-foreground">{label}</span>
        <span className="font-semibold tabular-nums">{pct}%</span>
      </div>
      <div className="relative h-1.5 w-full overflow-hidden rounded-full bg-muted">
        <motion.div
          initial={{ width: 0 }}
          animate={{ width: `${pct}%` }}
          transition={{ duration: 0.55, delay: index * 0.08, ease: 'easeOut' }}
          className={cn('h-full rounded-full', getConfidenceColor(className))}
        />
      </div>
    </motion.div>
  );
}

function TimeElapsed({ startTime }: { startTime: number }) {
  const [elapsed, setElapsed] = useState(0);
  useEffect(() => {
    const interval = setInterval(() => {
      setElapsed(Date.now() - startTime);
    }, 100);
    return () => clearInterval(interval);
  }, [startTime]);
  return <span className="tabular-nums text-muted-foreground">{(elapsed / 1000).toFixed(1)}s</span>;
}

export function MultimodalResults({
  data,
  error,
  loading,
  mode,
  onClear,
  onRetry,
}: MultimodalResultsProps) {
  const [copied, setCopied] = useState(false);
  const [copiedOcr, setCopiedOcr] = useState(false);
  const [isJsonOpen, setIsJsonOpen] = useState(false);
  const loadingStartRef = useRef<number | null>(null);

  useEffect(() => {
    if (loading && !loadingStartRef.current) {
      loadingStartRef.current = Date.now();
    } else if (!loading) {
      loadingStartRef.current = null;
    }
  }, [loading]);

  const handleCopyJson = async () => {
    if (!data) return;
    await navigator.clipboard.writeText(JSON.stringify(data, null, 2));
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const handleCopyOcr = async () => {
    if (!data?.ocr) return;
    await navigator.clipboard.writeText(data.ocr);
    setCopiedOcr(true);
    setTimeout(() => setCopiedOcr(false), 2000);
  };

  if (loading) {
    return (
      <motion.div initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} className="mt-6">
        <div className="rounded-2xl border bg-card p-6">
          <div className="flex flex-col items-center justify-center py-8">
            <div className="relative">
              <motion.div
                animate={{ rotate: 360 }}
                transition={{ duration: 1.5, repeat: Infinity, ease: 'linear' }}
                className="h-10 w-10 rounded-full border-2 border-muted border-t-[#E83C00]"
              />
              <div className="absolute inset-0 flex items-center justify-center">
                <div className="h-3 w-3 rounded-full bg-[#E83C00]" />
              </div>
            </div>
            <div className="mt-5 flex items-center gap-2 text-sm font-medium text-foreground">
              <Sparkles className="h-4 w-4 text-[#E83C00]" />
              <span>Analyzing {MODE_DISPLAY[mode] || 'Content'} with Multimodal AI</span>
            </div>
            <div className="mt-2.5 flex items-center gap-1.5 text-xs text-muted-foreground font-mono">
              <Loader2 className="h-3 w-3 animate-spin" />
              {loadingStartRef.current && <TimeElapsed startTime={loadingStartRef.current} />}
            </div>
          </div>
        </div>
      </motion.div>
    );
  }

  if (error) {
    return (
      <motion.div initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} className="mt-6">
        <div className="rounded-2xl border border-red-200 bg-red-50 p-5 space-y-3">
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-center gap-2.5 text-red-700 font-semibold text-sm">
              <AlertTriangle className="h-4 w-4 shrink-0" />
              <span>Multimodal AI Error</span>
            </div>
            <div className="flex items-center gap-1.5">
              {onRetry && (
                <Button
                  variant="outline"
                  size="sm"
                  onClick={onRetry}
                  className="h-7 text-xs border-red-200 bg-white text-red-700 hover:bg-red-100 cursor-pointer"
                >
                  <RefreshCw className="h-3 w-3 mr-1" />
                  Retry
                </Button>
              )}
              <Button variant="ghost" size="sm" onClick={onClear} className="h-7 text-xs text-red-700 cursor-pointer">
                Clear
              </Button>
            </div>
          </div>
          <p className="text-sm text-red-800 leading-relaxed">{error}</p>
        </div>
      </motion.div>
    );
  }

  if (!data) {
    return (
      <motion.div initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} className="mt-6">
        <div className="rounded-2xl border border-dashed bg-card p-6">
          <h2 className="text-sm font-semibold flex items-center gap-2">
            <Sparkles className="h-4 w-4 text-[#E83C00]" />
            Detection Results
          </h2>
          <p className="mt-3 text-sm text-muted-foreground leading-relaxed flex items-center flex-wrap gap-1">
            <span>Paste a suspicious message, URL, script, or upload a screenshot above, then hit</span>
            <span className="inline-flex items-center gap-1 rounded-[5px] bg-[#E83C00] px-1.5 py-0.5 text-white text-xs font-semibold shadow-2xs mx-1">
              <SendMatrixIcon className="w-3 h-3 text-white" />
              <span>Send</span>
            </span>
            <span>to verify threats in real time.</span>
          </p>
          <div className="mt-4 space-y-2">
            {[
              { icon: ShieldCheck, text: 'Multimodal deep learning + AI reasoning verdict' },
              { icon: Sparkles, text: 'Real-time signal fusion (NLP, URL, Script, Visual OCR)' },
              { icon: FileText, text: 'Structured JSON & automated dashboard telemetry sync' },
            ].map((item, i) => (
              <div key={i} className="flex items-center gap-2 text-sm text-muted-foreground">
                <item.icon className="h-3.5 w-3.5 text-[#E83C00]/80" />
                {item.text}
              </div>
            ))}
          </div>
        </div>
      </motion.div>
    );
  }

  // Conversational Chat response (when intent === 'chat')
  if (data.reply && !data.probs) {
    return (
      <motion.div initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} className="mt-6">
        <div className="rounded-2xl border bg-card">
          <div className="flex items-center justify-between px-5 py-4 border-b">
            <h2 className="text-sm font-semibold flex items-center gap-2">
              <Bot className="h-4 w-4 text-[#E83C00]" />
              CyberGuardian Chat Response
            </h2>
            <div className="flex items-center gap-2">
              <span className="text-xs text-muted-foreground flex items-center gap-1">
                <Clock className="h-3 w-3" />
                {data.latency_ms}ms
              </span>
              <Button variant="ghost" size="sm" className="h-7 text-xs" onClick={onClear}>
                <Trash2 className="h-3.5 w-3.5 mr-1" />
                Clear
              </Button>
            </div>
          </div>
          <div className="p-5">
            <div className="rounded-xl bg-muted/40 border p-4">
              <p className="text-sm leading-relaxed whitespace-pre-wrap text-foreground">
                {cleanMarkdown(data.reply)}
              </p>
            </div>
          </div>
        </div>
      </motion.div>
    );
  }

  const label = (data.label || 'benign').toLowerCase();
  const verdictStyle =
    label === 'phishing'
      ? {
          bg: 'bg-red-50',
          border: 'border-red-200',
          iconBg: 'bg-red-100',
          text: 'text-red-600',
          badge: 'bg-red-500 text-white',
          title: 'Phishing Detected',
          icon: <AlertTriangle className="h-4 w-4" />,
        }
      : label === 'malware'
        ? {
            bg: 'bg-purple-50',
            border: 'border-purple-200',
            iconBg: 'bg-purple-100',
            text: 'text-purple-600',
            badge: 'bg-purple-600 text-white',
            title: 'Malware / Malicious Payload',
            icon: <AlertTriangle className="h-4 w-4" />,
          }
        : {
            bg: 'bg-emerald-50',
            border: 'border-emerald-200',
            iconBg: 'bg-emerald-100',
            text: 'text-emerald-600',
            badge: 'bg-emerald-500 text-white',
            title: 'Benign Content',
            icon: <ShieldCheck className="h-4 w-4" />,
          };

  const probClasses =
    data.probs?.malware !== undefined ? ['benign', 'phishing', 'malware'] : ['benign', 'phishing'];

  return (
    <motion.div initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} className="mt-6">
      <div className="rounded-2xl border bg-card">
        {/* Header */}
        <div className="flex flex-wrap items-center justify-between gap-2 px-5 py-4 border-b">
          <div className="flex items-center gap-2">
            <Sparkles className="h-4 w-4 text-[#E83C00]" />
            <h2 className="text-sm font-semibold">
              Detection Result · {MODE_DISPLAY[data.mode] || data.mode.toUpperCase()}
            </h2>
            <Badge variant="outline" className="text-[11px] font-mono">
              {data.provider ? `${data.provider} · ` : ''}
              {data.model}
            </Badge>
          </div>
          <div className="flex items-center gap-2">
            <span className="text-xs text-muted-foreground flex items-center gap-1 mr-1">
              <Clock className="h-3 w-3" />
              {data.latency_ms}ms
            </span>
            <Button
              size="sm"
              className="h-7 px-2.5 text-xs font-medium bg-red-500 hover:bg-red-600 text-white border-0 cursor-pointer rounded-lg"
              onClick={onClear}
            >
              <Trash2 className="h-3 w-3 mr-1" />
              Clear Results
            </Button>
            <Button
              variant="outline"
              size="icon"
              className="h-7 w-7 cursor-pointer rounded-lg"
              onClick={handleCopyJson}
              title="Copy response JSON"
            >
              {copied ? <Check className="h-3.5 w-3.5 text-emerald-500" /> : <Copy className="h-3.5 w-3.5" />}
            </Button>
          </div>
        </div>

        <div className="p-5 space-y-4">
          {/* Verdict Banner */}
          <div className={cn('rounded-xl p-4 border flex items-center justify-between gap-3', verdictStyle.bg, verdictStyle.border)}>
            <div className="flex items-center gap-3">
              <div className={cn('p-2.5 rounded-full', verdictStyle.iconBg)}>
                <span className={verdictStyle.text}>{verdictStyle.icon}</span>
              </div>
              <div>
                <span className={cn('px-3 py-1 rounded-full text-xs font-semibold inline-block', verdictStyle.badge)}>
                  {verdictStyle.title}
                </span>
                {data.detectedBrand && (
                  <p className="text-xs text-slate-600 mt-1">
                    Impersonated Brand: <strong>{data.detectedBrand}</strong>
                  </p>
                )}
              </div>
            </div>
            {data.signals && (
              <div className="hidden sm:flex items-center gap-2 text-xs text-slate-600 font-mono">
                <span>Ensemble Risk: {(data.signals.ensemble * 100).toFixed(0)}%</span>
              </div>
            )}
          </div>

          {/* Confidence Scores */}
          {data.probs && (
            <div className="rounded-xl border bg-muted/20 p-4">
              <h3 className="text-sm font-semibold mb-3 flex items-center gap-2">
                <Sparkles className="h-4 w-4 text-[#E83C00]" />
                Confidence Analysis
              </h3>
              <div className="space-y-3">
                {probClasses.map((cls, idx) => (
                  <ConfidenceBar
                    key={cls}
                    className={cls}
                    value={(data.probs as Record<string, number>)[cls] || 0}
                    index={idx}
                  />
                ))}
              </div>
            </div>
          )}

          {/* Multimodal Signal Breakdown */}
          {data.signals && (
            <div className="rounded-xl border bg-muted/20 p-4">
              <h3 className="text-sm font-semibold mb-3 flex items-center gap-2">
                <Code className="h-4 w-4 text-[#E83C00]" />
                Multimodal Signal Breakdown
              </h3>
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
                <div className="rounded-lg bg-white border p-2.5">
                  <span className="text-muted-foreground block">NLP Signal</span>
                  <span className="font-semibold text-sm">{(data.signals.nlp * 100).toFixed(0)}%</span>
                </div>
                <div className="rounded-lg bg-white border p-2.5">
                  <span className="text-muted-foreground block">URL / Graph</span>
                  <span className="font-semibold text-sm">{(data.signals.url * 100).toFixed(0)}%</span>
                </div>
                <div className="rounded-lg bg-white border p-2.5">
                  <span className="text-muted-foreground block">Visual / OCR</span>
                  <span className="font-semibold text-sm">{(data.signals.visual * 100).toFixed(0)}%</span>
                </div>
                <div className="rounded-lg bg-white border p-2.5">
                  <span className="text-muted-foreground block">AI Reasoning</span>
                  <span className="font-semibold text-sm">{(data.signals.ai * 100).toFixed(0)}%</span>
                </div>
              </div>
              {data.hfModels && data.hfModels.length > 0 && (
                <div className="mt-3 pt-3 border-t border-border/60 space-y-1.5">
                  <span className="text-[11px] font-medium text-muted-foreground block">
                    Hugging Face Neural Models (xynaxdev)
                  </span>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                    {data.hfModels.map((hf) => {
                      const threatPct = ((1 - hf.probs.benign) * 100).toFixed(1);
                      return (
                        <div
                          key={hf.repoId}
                          className="flex items-center justify-between gap-2 rounded-lg bg-white border px-3 py-2 text-xs"
                        >
                          <div className="min-w-0">
                            <div className="font-mono font-medium text-foreground truncate">{hf.repoId}</div>
                            <div className="text-[11px] text-muted-foreground">
                              {hf.runtime} · {hf.latencyMs}ms
                            </div>
                          </div>
                          <span
                            className={cn(
                              'font-mono font-semibold tabular-nums shrink-0',
                              hf.label === 'benign' ? 'text-emerald-700' : 'text-red-600'
                            )}
                          >
                            {hf.label.toUpperCase()} ({threatPct}%)
                          </span>
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* AI Explanation */}
          {data.explanation && (
            <div className="rounded-xl border border-blue-200 bg-blue-50/80 p-4">
              <h3 className="text-sm font-semibold text-blue-800 mb-2 flex items-center gap-2">
                <Sparkles className="h-4 w-4" />
                AI Analysis
              </h3>
              <p className="text-sm text-blue-900/90 leading-relaxed whitespace-pre-wrap">
                {cleanMarkdown(data.explanation)}
              </p>
            </div>
          )}

          {/* Indicators */}
          {data.indicators && data.indicators.length > 0 && (
            <div className="rounded-xl border bg-muted/20 p-4">
              <h3 className="text-sm font-semibold mb-2">Threat Indicators</h3>
              <div className="flex flex-wrap gap-2">
                {data.indicators.map((ind) => (
                  <Badge key={ind} variant="outline" className="text-xs font-mono bg-white">
                    {ind}
                  </Badge>
                ))}
              </div>
            </div>
          )}

          {/* Extracted OCR Text */}
          {data.ocr && (
            <div className="rounded-xl border bg-muted/20 p-4">
              <div className="flex items-center justify-between mb-2">
                <h3 className="text-sm font-semibold flex items-center gap-2">
                  <FileText className="h-4 w-4 text-[#E83C00]" />
                  Extracted Text (OCR)
                </h3>
                <Button variant="ghost" size="sm" className="h-7 px-2 text-xs" onClick={handleCopyOcr}>
                  {copiedOcr ? <Check className="h-3.5 w-3.5 text-emerald-600" /> : <Copy className="h-3.5 w-3.5" />}
                </Button>
              </div>
              <p className="text-sm text-muted-foreground leading-relaxed whitespace-pre-wrap max-h-40 overflow-y-auto">
                {data.ocr}
              </p>
            </div>
          )}

          {/* Analyzed URL */}
          {data.url && (
            <div className="rounded-xl border bg-muted/20 p-4">
              <h3 className="text-sm font-semibold mb-1.5 flex items-center gap-2">
                <Link2 className="h-4 w-4 text-[#E83C00]" />
                Analyzed URL
              </h3>
              <p className="text-sm text-muted-foreground break-all font-mono">{data.url}</p>
            </div>
          )}

          {/* Raw JSON Collapsible */}
          <div>
            <button
              type="button"
              onClick={() => setIsJsonOpen(!isJsonOpen)}
              className="w-full flex items-center justify-between py-3 px-4 rounded-xl border bg-muted/20 hover:bg-muted/40 transition-colors text-sm font-medium cursor-pointer"
            >
              <span className="flex items-center gap-2">
                <FileText className="h-4 w-4" />
                View Raw Response
              </span>
              <motion.div animate={{ rotate: isJsonOpen ? 180 : 0 }} transition={{ duration: 0.2 }}>
                <ChevronDown className="h-4 w-4" />
              </motion.div>
            </button>
            <AnimatePresence>
              {isJsonOpen && (
                <motion.div
                  initial={{ opacity: 0 }}
                  animate={{ opacity: 1 }}
                  exit={{ opacity: 0 }}
                  className="mt-2 rounded-xl border bg-muted/10 p-4"
                >
                  <pre className="max-h-60 overflow-auto text-xs leading-relaxed font-mono text-muted-foreground select-text">
                    {JSON.stringify(data, null, 2)}
                  </pre>
                </motion.div>
              )}
            </AnimatePresence>
          </div>
        </div>
      </div>
    </motion.div>
  );
}
