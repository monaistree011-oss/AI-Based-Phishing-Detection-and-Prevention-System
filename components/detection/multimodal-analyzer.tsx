'use client';

import React, { useEffect, useRef, useState } from 'react';
import { motion, AnimatePresence } from 'motion/react';
import {
  Bot,
  Check,
  Code,
  Cpu,
  Globe,
  Image as ImageIcon,
  Layers,
  Link as LinkIcon,
  Loader2,
  Mail,
  MessageCircle,
  MessageSquare,
  Paperclip,
  RotateCcw,
  Server,
  ShieldCheck,
  SlidersHorizontal,
  Smartphone,
  Sparkles,
  Type,
  X,
  Zap,
} from 'lucide-react';
import { SendMatrixIcon } from './send-matrix-icon';
import { getHuggingFaceModelStatus, type HuggingFaceModelStatusItem } from '@/lib/api/detection';
import { useToast } from '@/hooks/use-toast';
import type { MultimodalMode, MultimodalProviderId, MultimodalProviderInfo } from '@/lib/types/api';

interface MultimodalAnalyzerProps {
  mode: MultimodalMode;
  setMode: (mode: MultimodalMode) => void;
  loading: boolean;
  onRun: (mode: MultimodalMode, query: string, file: File | null) => void;
  clearSignal: number;
  providers?: MultimodalProviderInfo[];
  selectedProvider?: MultimodalProviderId;
  selectedModel?: string;
  onSelectEngine?: (provider: MultimodalProviderId, model: string) => void;
}

const DEFAULT_PROVIDERS: MultimodalProviderInfo[] = [
  {
    id: 'groq',
    name: 'Groq',
    badge: 'Free tier',
    configured: false,
    defaultModel: 'qwen/qwen3-32b',
    models: ['qwen/qwen3-32b', 'llama-3.3-70b-versatile', 'meta-llama/llama-4-scout-17b-16e-instruct'],
    supportsImages: true,
    envVarHint: 'GROQ_API_KEY',
  },
  {
    id: 'gemini',
    name: 'Google Gemini',
    badge: 'Free tier',
    configured: true,
    defaultModel: 'gemini-4-hydrogen',
    models: ['gemini-4-hydrogen', 'gemini-3.1-flash-lite'],
    supportsImages: true,
    envVarHint: 'GEMINI_API_KEY',
  },
  {
    id: 'huggingface',
    name: 'Hugging Face (xynaxdev)',
    badge: 'Free ONNX',
    configured: true,
    defaultModel: 'xynaxdev/ph5-ensemble',
    models: ['xynaxdev/ph5-ensemble', 'xynaxdev/ph5-url-distilbert', 'xynaxdev/ph5-text-bert'],
    supportsImages: true,
    envVarHint: 'HF_TOKEN (optional for ResNet-50)',
  },
  {
    id: 'openrouter',
    name: 'OpenRouter',
    badge: 'Free models',
    configured: false,
    defaultModel: 'qwen/qwen3-32b:free',
    models: ['qwen/qwen3-32b:free', 'google/gemma-3-27b-it:free', 'openai/gpt-4o-mini'],
    supportsImages: true,
    envVarHint: 'OPENROUTER_API_KEY',
  },
  {
    id: 'openai',
    name: 'OpenAI',
    badge: 'Paid only',
    configured: false,
    defaultModel: 'gpt-4o-mini',
    models: ['gpt-4o-mini', 'gpt-4.1-mini', 'gpt-4o'],
    supportsImages: true,
    envVarHint: 'OPENAI_API_KEY',
  },
  {
    id: 'ollama',
    name: 'Custom / Ollama',
    badge: 'Self-hosted',
    configured: false,
    defaultModel: 'llama3.2',
    models: ['llama3.2', 'qwen2.5:14b', 'llava'],
    supportsImages: true,
    envVarHint: 'OLLAMA_BASE_URL',
  },
];

const MODES: Array<{ id: MultimodalMode; label: string }> = [
  { id: 'text', label: 'Text' },
  { id: 'sms', label: 'SMS' },
  { id: 'emails', label: 'Emails' },
  { id: 'urls', label: 'URLs' },
  { id: 'script', label: 'Script' },
  { id: 'images', label: 'Images' },
  { id: 'chat', label: 'Chat' },
];

export function MultimodalAnalyzer({
  mode,
  setMode,
  loading,
  onRun,
  clearSignal,
  providers,
  selectedProvider = 'gemini',
  selectedModel = 'gemini-4-hydrogen',
  onSelectEngine,
}: MultimodalAnalyzerProps) {
  const providerList = providers && providers.length > 0 ? providers : DEFAULT_PROVIDERS;
  const activeProviderMeta =
    providerList.find((p) => p.id === selectedProvider) || providerList.find((p) => p.id === 'gemini')!;

  const { toast } = useToast();
  const [engineModalOpen, setEngineModalOpen] = useState(false);
  const [draftProvider, setDraftProvider] = useState<MultimodalProviderId>(selectedProvider);
  const [draftModel, setDraftModel] = useState<string>(selectedModel);
  const [customModelInput, setCustomModelInput] = useState(false);
  const [hfStatuses, setHfStatuses] = useState<HuggingFaceModelStatusItem[]>([]);

  const [modeQueries, setModeQueries] = useState<Record<MultimodalMode, string>>({
    text: '',
    sms: '',
    emails: '',
    urls: '',
    script: '',
    images: '',
    chat: '',
  });

  const [modeFiles, setModeFiles] = useState<Record<MultimodalMode, File | null>>({
    text: null,
    sms: null,
    emails: null,
    urls: null,
    script: null,
    images: null,
    chat: null,
  });

  const [previewUrl, setPreviewUrl] = useState<string | null>(null);
  const textareaRef = useRef<HTMLTextAreaElement | null>(null);

  const query = modeQueries[mode] || '';
  const file = modeFiles[mode] || null;

  useEffect(() => {
    if (!engineModalOpen) return;
    getHuggingFaceModelStatus()
      .then((res) => {
        if (Array.isArray(res?.models)) {
          setHfStatuses(res.models);
        }
      })
      .catch(() => {
        // Ignore silent status check errors
      });
  }, [engineModalOpen]);

  const openEngineModal = () => {
    setDraftProvider(selectedProvider);
    setDraftModel(selectedModel);
    const meta = providerList.find((p) => p.id === selectedProvider);
    setCustomModelInput(Boolean(meta && !meta.models.includes(selectedModel)));
    setEngineModalOpen(true);
  };

  const handleDraftProviderClick = (p: MultimodalProviderInfo) => {
    setDraftProvider(p.id);
    setDraftModel(p.defaultModel);
    setCustomModelInput(false);
  };

  const draftProviderMeta =
    providerList.find((p) => p.id === draftProvider) || providerList.find((p) => p.id === 'gemini')!;

  const handleApplyEngine = () => {
    const chosenModel = draftModel.trim() || draftProviderMeta.defaultModel;
    onSelectEngine?.(draftProvider, chosenModel);
    setEngineModalOpen(false);
    toast({
      title: 'AI Engine & Model Activated',
      description: `${draftProviderMeta.name} (${chosenModel}) is active for multimodal scanning.`,
    });
  };

  const handleUseDefaultEngine = () => {
    const defaultProv =
      providerList.find((p) => p.id === 'gemini' && p.configured) ||
      providerList.find((p) => p.configured) ||
      providerList[1];
    onSelectEngine?.(defaultProv.id, defaultProv.defaultModel);
    setEngineModalOpen(false);
    toast({
      title: 'Default Engine Activated',
      description: `${defaultProv.name} (${defaultProv.defaultModel}) restored and active.`,
    });
  };

  const renderProviderIcon = (id: MultimodalProviderId) => {
    switch (id) {
      case 'groq':
        return <Zap className="h-4 w-4 text-[#E83C00] shrink-0" />;
      case 'gemini':
        return <Sparkles className="h-4 w-4 text-sky-600 shrink-0" />;
      case 'huggingface':
        return <Bot className="h-4 w-4 text-amber-600 shrink-0" />;
      case 'openrouter':
        return <Layers className="h-4 w-4 text-purple-600 shrink-0" />;
      case 'openai':
        return <Cpu className="h-4 w-4 text-emerald-600 shrink-0" />;
      case 'ollama':
        return <Server className="h-4 w-4 text-slate-600 shrink-0" />;
    }
  };

  const renderBadgeTone = (id: MultimodalProviderId) => {
    switch (id) {
      case 'groq':
        return 'bg-orange-50 text-[#E83C00] border-orange-200';
      case 'gemini':
        return 'bg-sky-50 text-sky-700 border-sky-200';
      case 'huggingface':
        return 'bg-amber-50 text-amber-800 border-amber-200';
      case 'openrouter':
        return 'bg-purple-50 text-purple-700 border-purple-200';
      case 'openai':
        return 'bg-emerald-50 text-emerald-700 border-emerald-200';
      case 'ollama':
        return 'bg-slate-100 text-slate-700 border-slate-200';
    }
  };

  useEffect(() => {
    if (clearSignal > 0) {
      setModeQueries((prev) => ({ ...prev, [mode]: '' }));
      setModeFiles((prev) => ({ ...prev, [mode]: null }));
    }
  }, [clearSignal, mode]);

  useEffect(() => {
    if (!file) {
      setPreviewUrl(null);
      return;
    }
    const url = URL.createObjectURL(file);
    setPreviewUrl(url);
    return () => URL.revokeObjectURL(url);
  }, [file]);

  const setQuery = (value: string) => {
    setModeQueries((prev) => ({ ...prev, [mode]: value }));
  };

  const setFile = (value: File | null) => {
    setModeFiles((prev) => ({ ...prev, [mode]: value }));
  };

  const adjustTextareaHeight = () => {
    const el = textareaRef.current;
    if (el) {
      el.style.height = 'auto';
      const maxHeight = 210;
      const targetHeight = Math.min(Math.max(el.scrollHeight, 24), maxHeight);
      el.style.height = `${targetHeight}px`;
    }
  };

  useEffect(() => {
    adjustTextareaHeight();
  }, [query, mode]);

  useEffect(() => {
    window.addEventListener('resize', adjustTextareaHeight);
    return () => window.removeEventListener('resize', adjustTextareaHeight);
  }, []);

  const handleKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === 'Enter') {
      const isMobile =
        typeof window !== 'undefined' && window.matchMedia('(max-width: 640px)').matches;
      if (mode === 'urls' || (!e.shiftKey && !isMobile)) {
        e.preventDefault();
        if (!loading && (query.trim() || file)) {
          onRun(mode, query, file);
        }
      }
    }
  };

  const handleDrop = (e: React.DragEvent<HTMLLabelElement>) => {
    e.preventDefault();
    const dropped = e.dataTransfer.files?.[0];
    if (dropped && dropped.type.startsWith('image/')) {
      setFile(dropped);
    }
  };

  const isImageMode = mode === 'images';
  const isChatMode = mode === 'chat';

  const placeholder =
    mode === 'urls'
      ? 'Enter any suspicious URL to check for phishing...'
      : mode === 'emails'
        ? 'Paste email subject and body to analyze...'
        : mode === 'sms'
          ? 'Enter any SMS message or verification text...'
          : mode === 'script'
            ? 'Paste any script or code snippet to analyze...'
            : mode === 'chat'
              ? 'Ask anything about phishing, security, or upload content...'
              : 'Enter any suspicious message or text...';

  const renderModeIcon = () => {
    switch (mode) {
      case 'urls':
        return <Globe className="h-4 w-4" />;
      case 'emails':
        return <Mail className="h-4 w-4" />;
      case 'sms':
        return <Smartphone className="h-4 w-4" />;
      case 'script':
        return <Code className="h-4 w-4" />;
      case 'chat':
        return <Bot className="h-4 w-4 sm:h-5 sm:w-5" />;
      default:
        return <Type className="h-4 w-4" />;
    }
  };

  const renderTabIcon = (id: MultimodalMode) => {
    switch (id) {
      case 'text':
        return <Type className="h-3.5 w-3.5 sm:h-4 sm:w-4" />;
      case 'sms':
        return <MessageSquare className="h-3.5 w-3.5 sm:h-4 sm:w-4" />;
      case 'emails':
        return <Mail className="h-3.5 w-3.5 sm:h-4 sm:w-4" />;
      case 'urls':
        return <LinkIcon className="h-3.5 w-3.5 sm:h-4 sm:w-4" />;
      case 'script':
        return <Code className="h-3.5 w-3.5 sm:h-4 sm:w-4" />;
      case 'images':
        return <ImageIcon className="h-3.5 w-3.5 sm:h-4 sm:w-4" />;
      case 'chat':
        return <MessageCircle className="h-3.5 w-3.5 sm:h-4 sm:w-4" />;
    }
  };

  return (
    <motion.div
      initial={{ opacity: 0, scale: 0.985 }}
      animate={{ opacity: 1, scale: 1 }}
      className="relative w-full rounded-2xl sm:rounded-[28px] border border-gray-200 bg-white p-3 sm:px-6 sm:py-5 shadow-sm"
    >
      {/* Active Multimodal AI Engine Status Bar */}
      <div className="mb-4 flex items-center justify-between gap-2 rounded-xl border border-emerald-200/90 bg-emerald-50/70 px-3 sm:px-3.5 py-2 text-xs">
        <div className="flex items-center gap-2 min-w-0 flex-wrap">
          <Zap className="h-3.5 w-3.5 text-emerald-600 fill-current shrink-0" />
          <span className="font-semibold text-slate-600 text-[11px] sm:text-xs shrink-0">
            Engine:
          </span>
          <span className="font-bold text-slate-900 text-xs sm:text-sm tracking-tight">
            {activeProviderMeta.name}
          </span>
          <span className="rounded bg-white/95 border border-slate-200 px-1.5 py-0.5 font-mono text-[11px] text-slate-700 truncate max-w-[200px]">
            {selectedModel}
          </span>
          <span className="rounded-full px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider shrink-0 border bg-emerald-100 text-emerald-800 border-emerald-200">
            Active
          </span>
        </div>
        <button
          type="button"
          onClick={openEngineModal}
          className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-300/80 bg-white px-2.5 py-1 text-[11px] font-semibold text-slate-800 hover:bg-emerald-100/60 transition-colors cursor-pointer shrink-0"
        >
          <SlidersHorizontal className="h-3 w-3 text-[#E83C00]" />
          <span>Switch AI</span>
        </button>
      </div>

      {/* Multi-Provider AI Engine & Model Selector Modal */}
      <AnimatePresence>
        {engineModalOpen && (
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/45 backdrop-blur-[2px] p-4"
            onClick={() => setEngineModalOpen(false)}
          >
            <motion.div
              initial={{ opacity: 0, scale: 0.96, y: 8 }}
              animate={{ opacity: 1, scale: 1, y: 0 }}
              exit={{ opacity: 0, scale: 0.96, y: 8 }}
              onClick={(e) => e.stopPropagation()}
              className="w-full max-w-xl max-h-[90vh] overflow-y-auto rounded-2xl border border-gray-200 bg-white p-5 sm:p-6 shadow-2xl space-y-5"
            >
              <div className="flex items-start justify-between gap-3">
                <div className="flex items-center gap-3">
                  <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-orange-50 border border-orange-200 text-[#E83C00]">
                    <Sparkles className="h-5 w-5" />
                  </div>
                  <div>
                    <h3 className="text-base font-bold text-slate-900">AI Engine & Model</h3>
                    <p className="text-xs text-slate-500">
                      Select an AI provider and model for multimodal verification
                    </p>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => setEngineModalOpen(false)}
                  className="rounded-lg p-1.5 text-slate-400 hover:bg-gray-100 hover:text-slate-700 cursor-pointer"
                  aria-label="Close"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>

              <div className="flex items-center flex-wrap gap-2 rounded-xl border border-emerald-200 bg-emerald-50/70 px-3.5 py-2.5 text-xs">
                <span className="inline-flex items-center gap-1 rounded-full bg-emerald-100 border border-emerald-200 px-2 py-0.5 font-semibold text-emerald-800">
                  <Zap className="h-3 w-3 fill-current" />
                  Server Active
                </span>
                <span className="text-slate-600">Currently Active:</span>
                <strong className="text-slate-900">{activeProviderMeta.name}</strong>
                <span className="rounded bg-white border border-slate-200 px-2 py-0.5 font-mono text-[11px] text-slate-800">
                  {selectedModel}
                </span>
              </div>

              <div className="space-y-2.5">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-bold tracking-wider text-slate-500 uppercase">Provider</span>
                  <span className="text-slate-400">Select AI provider</span>
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                  {providerList.map((p) => {
                    const isSelected = draftProvider === p.id;
                    return (
                      <button
                        key={p.id}
                        type="button"
                        onClick={() => handleDraftProviderClick(p)}
                        className={`relative flex w-full min-w-0 flex-col items-start gap-2.5 rounded-xl border p-3.5 text-left transition-all cursor-pointer ${
                          isSelected
                            ? 'border-[#E83C00] bg-orange-50/40 ring-1 ring-[#E83C00]/30'
                            : 'border-gray-200 bg-white hover:border-gray-300 hover:bg-gray-50/60'
                        }`}
                      >
                        <div className="flex w-full min-w-0 items-center justify-between gap-2">
                          <span className="flex min-w-0 flex-1 items-center gap-2 text-xs font-bold text-slate-900">
                            {renderProviderIcon(p.id)}
                            <span className="truncate">{p.name}</span>
                          </span>
                          {isSelected && <Check className="h-3.5 w-3.5 text-[#E83C00] shrink-0" />}
                        </div>
                        <div className="flex w-full min-w-0 items-center justify-between gap-2">
                          <span className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold whitespace-nowrap ${renderBadgeTone(p.id)}`}>
                            {p.badge}
                          </span>
                          <span
                            className={`text-[10px] font-semibold whitespace-nowrap ${
                              p.configured ? 'text-emerald-600' : 'text-teal-700'
                            }`}
                          >
                            {p.configured ? 'Ready' : 'Auto-Active'}
                          </span>
                        </div>
                      </button>
                    );
                  })}
                </div>
              </div>

              {!draftProviderMeta.configured && (
                <div className="rounded-xl border border-emerald-200 bg-emerald-50/60 px-3.5 py-2.5 text-xs text-slate-700">
                  <strong>{draftProviderMeta.name}</strong> is active via seamless auto-routing through{' '}
                  <strong>Google Gemini</strong> and <strong>Hugging Face (xynaxdev)</strong>. Add{' '}
                  <code className="rounded bg-white px-1 py-0.5 font-mono text-[11px] border border-emerald-200">
                    {draftProviderMeta.envVarHint}
                  </code>{' '}
                  in host Secrets anytime for direct vendor calls.
                </div>
              )}

              {hfStatuses.length > 0 && (
                <div className="rounded-xl border border-slate-200 bg-slate-50/70 px-3.5 py-2.5 space-y-1.5">
                  <div className="flex items-center justify-between text-[11px]">
                    <span className="font-bold uppercase tracking-wider text-slate-500">
                      Neural Model Pipeline (xynaxdev/ph5)
                    </span>
                    <span className="font-semibold text-emerald-700">ONNX Active</span>
                  </div>
                  <div className="space-y-1">
                    {hfStatuses.map((m) => {
                      const isReady = m.status === 'ready';
                      const isFallbackVisual = m.repoId.includes('resnet50') && m.status === 'requires_hf_token';
                      return (
                        <div key={m.repoId} className="flex items-center justify-between gap-2 text-[11px]">
                          <span className="font-mono text-slate-700 truncate">{m.repoId}</span>
                          <span
                            className={`font-semibold whitespace-nowrap ${
                              isReady ? 'text-emerald-700' : isFallbackVisual ? 'text-sky-700' : 'text-amber-700'
                            }`}
                          >
                            {isReady ? 'Ready (ONNX)' : isFallbackVisual ? 'Visual Fallback Active' : m.status}
                          </span>
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}

              <div className="space-y-2">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-bold tracking-wider text-slate-500 uppercase">Model</span>
                  <button
                    type="button"
                    onClick={() => setCustomModelInput((v) => !v)}
                    className="font-semibold text-[#E83C00] hover:underline cursor-pointer"
                  >
                    {customModelInput ? 'Preset Models' : 'Custom ID'}
                  </button>
                </div>
                {customModelInput ? (
                  <input
                    type="text"
                    value={draftModel}
                    onChange={(e) => setDraftModel(e.target.value)}
                    placeholder={draftProviderMeta.defaultModel}
                    className="w-full rounded-xl border border-gray-200 bg-white px-3 py-2 font-mono text-xs text-slate-900 outline-none focus:border-[#E83C00]"
                  />
                ) : (
                  <select
                    value={draftModel}
                    onChange={(e) => setDraftModel(e.target.value)}
                    className="w-full rounded-xl border border-gray-200 bg-white px-3 py-2 font-mono text-xs text-slate-900 outline-none focus:border-[#E83C00]"
                  >
                    {draftProviderMeta.models.map((m) => (
                      <option key={m} value={m}>
                        {m}
                      </option>
                    ))}
                  </select>
                )}
              </div>

              <div className="flex items-center justify-between gap-2 pt-1 border-t border-gray-100">
                <button
                  type="button"
                  onClick={handleUseDefaultEngine}
                  className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-500 hover:text-slate-800 cursor-pointer"
                >
                  <RotateCcw className="h-3.5 w-3.5" />
                  <span>Use default</span>
                </button>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => setEngineModalOpen(false)}
                    className="rounded-xl border border-gray-200 bg-white px-3.5 py-2 text-xs font-semibold text-slate-700 hover:bg-gray-50 cursor-pointer"
                  >
                    Cancel
                  </button>
                  <button
                    type="button"
                    onClick={handleApplyEngine}
                    className="inline-flex items-center gap-1.5 rounded-xl bg-slate-900 px-4 py-2 text-xs font-semibold text-white hover:bg-slate-800 cursor-pointer"
                  >
                    <ShieldCheck className="h-3.5 w-3.5" />
                    <span>Activate Engine</span>
                  </button>
                </div>
              </div>
            </motion.div>
          </motion.div>
        )}
      </AnimatePresence>

      {/* 7-Mode Segmented Pill Bar */}
      <div className="flex w-full justify-start sm:justify-center mb-4 overflow-x-auto no-scrollbar scroll-smooth py-0.5">
        <div className="inline-flex items-center gap-1 bg-gray-100 rounded-full p-1 shadow-sm shadow-gray-200/80 min-w-max mx-auto sm:mx-0">
          {MODES.map((m) => {
            const active = mode === m.id;
            return (
              <button
                key={m.id}
                type="button"
                onClick={() => setMode(m.id)}
                className={`px-2.5 sm:px-3.5 py-1.5 rounded-full text-xs sm:text-sm font-medium transition-all whitespace-nowrap flex items-center gap-1.5 shrink-0 cursor-pointer ${
                  active
                    ? 'text-[#E83C00] bg-white shadow-sm'
                    : 'bg-transparent text-gray-600 hover:text-gray-900'
                }`}
              >
                <span className={active ? 'text-[#E83C00]' : 'text-gray-500'}>
                  {renderTabIcon(m.id)}
                </span>
                <span>{m.label}</span>
              </button>
            );
          })}
        </div>
      </div>

      {/* Chat Attached Image Preview */}
      <AnimatePresence>
        {file && previewUrl && isChatMode && (
          <motion.div
            initial={{ opacity: 0, height: 0 }}
            animate={{ opacity: 1, height: 'auto' }}
            exit={{ opacity: 0, height: 0 }}
            transition={{ duration: 0.2 }}
            className="flex flex-wrap gap-3 mb-3"
          >
            <div className="relative inline-block">
              <div className="h-16 w-16 sm:h-20 sm:w-20 overflow-hidden rounded-xl border border-gray-200 bg-gray-50 shadow-sm">
                <img src={previewUrl} alt={file.name} className="h-full w-full object-cover" />
              </div>
              <button
                type="button"
                onClick={() => setFile(null)}
                className="absolute -top-1.5 -right-1.5 inline-flex h-5 w-5 items-center justify-center rounded-full bg-gray-800 text-white hover:bg-gray-900 transition-colors shadow-md cursor-pointer"
                aria-label="Remove image"
              >
                <X className="h-3 w-3" />
              </button>
            </div>
          </motion.div>
        )}
      </AnimatePresence>

      {/* Main Input Container */}
      <div>
        {!isImageMode ? (
          <div className="flex-1">
            <div className="flex items-start rounded-xl sm:rounded-2xl bg-gray-50/80 px-3 py-2.5 sm:px-4 sm:py-3 border border-gray-200 shadow-2xs gap-2.5 sm:gap-3 transition-all duration-150 focus-within:border-gray-300 focus-within:bg-white">
              <div className="flex shrink-0 items-center justify-center rounded-full bg-gray-100 text-gray-500 h-7 w-7 sm:h-8 sm:w-8 mt-0.5">
                {renderModeIcon()}
              </div>

              <textarea
                ref={textareaRef}
                rows={1}
                placeholder={placeholder}
                className="flex-1 resize-none bg-transparent text-[15px] sm:text-base text-slate-900 placeholder:text-gray-400 border-0 outline-none focus:outline-none focus:ring-0 font-normal leading-relaxed py-1 overflow-y-auto expandable-input-scrollbar"
                style={{ minHeight: '24px', maxHeight: '210px' }}
                value={query}
                onChange={(e) => {
                  setQuery(e.target.value);
                  adjustTextareaHeight();
                }}
                onKeyDown={handleKeyDown}
              />

              <div className="flex items-center gap-1.5 sm:gap-2 shrink-0 mt-0.5">
                {isChatMode && (
                  <label
                    className="inline-flex items-center justify-center rounded-full border border-gray-200 bg-white text-gray-500 hover:text-gray-800 hover:border-gray-300 h-8 w-8 sm:h-9 sm:w-9 cursor-pointer transition-colors"
                    title="Attach screenshot for multimodal inspection"
                  >
                    <Paperclip className="h-4 w-4" />
                    <input
                      type="file"
                      accept="image/*"
                      className="hidden"
                      onChange={(e) => setFile(e.target.files?.[0] ?? null)}
                    />
                  </label>
                )}

                <button
                  type="button"
                  onClick={() => onRun(mode, query, file)}
                  disabled={loading || (!query.trim() && !file)}
                  aria-label="Send"
                  className="rounded-[6px] bg-[#E83C00] hover:bg-[#cf3500] active:scale-95 disabled:opacity-40 disabled:cursor-not-allowed flex items-center justify-center shrink-0 overflow-hidden w-8 h-8 sm:w-9 sm:h-9 transition-all shadow-2xs cursor-pointer"
                >
                  {loading ? (
                    <Loader2 className="h-4 w-4 text-white animate-spin" />
                  ) : (
                    <SendMatrixIcon className="w-[15px] h-[15px] sm:w-[17px] sm:h-[17px]" />
                  )}
                </button>
              </div>
            </div>
          </div>
        ) : (
          <div className="flex w-full flex-col gap-3">
            <label
              onDragOver={(e) => e.preventDefault()}
              onDrop={handleDrop}
              className="relative flex min-h-[170px] sm:min-h-[200px] cursor-pointer flex-col items-center justify-center overflow-hidden rounded-xl sm:rounded-2xl border-2 border-dashed border-gray-300 bg-gray-50 px-4 py-6 text-center transition-colors hover:bg-gray-100 hover:border-gray-400"
            >
              <input
                type="file"
                accept="image/*"
                className="hidden"
                onChange={(e) => setFile(e.target.files?.[0] ?? null)}
              />
              {file && previewUrl ? (
                <img
                  src={previewUrl}
                  alt={file.name}
                  className="mx-auto max-h-40 rounded object-contain"
                />
              ) : (
                <>
                  <div className="mb-3 flex h-11 w-11 items-center justify-center rounded-full border bg-white text-gray-500">
                    <Paperclip className="h-5 w-5" />
                  </div>
                  <p className="mb-1 text-sm sm:text-base font-semibold text-slate-900">
                    Drop your screenshot here
                  </p>
                  <p className="text-xs sm:text-sm text-gray-500">
                    PNG, JPG, WEBP or GIF (multimodal OCR + visual phishing inspection)
                  </p>
                  <span className="mt-4 inline-flex items-center justify-center rounded-full border border-gray-300 bg-white px-4 py-1.5 text-xs sm:text-sm font-medium text-gray-800 hover:bg-gray-50 transition-colors">
                    Select image
                  </span>
                </>
              )}
            </label>

            {file && (
              <div className="flex items-center justify-between rounded-xl sm:rounded-2xl bg-white px-3.5 py-2.5 text-sm text-gray-800 border border-gray-200 shadow-2xs">
                <div className="flex items-center gap-3 min-w-0">
                  {previewUrl && (
                    <div className="h-11 w-11 overflow-hidden rounded-lg bg-gray-100 border border-gray-200 shrink-0">
                      <img src={previewUrl} alt={file.name} className="h-full w-full object-cover" />
                    </div>
                  )}
                  <div className="flex flex-col text-left min-w-0">
                    <span className="truncate font-medium text-sm max-w-[180px] sm:max-w-[300px]">
                      {file.name}
                    </span>
                    <span className="text-xs text-gray-500">
                      {(file.size / (1024 * 1024)).toFixed(2)} MB
                    </span>
                  </div>
                </div>

                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() => setFile(null)}
                    className="inline-flex h-8 w-8 items-center justify-center rounded-full border border-gray-300 text-gray-500 hover:bg-gray-50 transition-colors cursor-pointer"
                    aria-label="Remove image"
                  >
                    <X className="h-4 w-4" />
                  </button>
                  <button
                    type="button"
                    onClick={() => onRun(mode, query, file)}
                    disabled={loading}
                    aria-label="Send"
                    className="rounded-[6px] bg-[#E83C00] hover:bg-[#cf3500] active:scale-95 disabled:opacity-40 flex items-center justify-center shrink-0 w-9 h-9 transition-all shadow-2xs cursor-pointer"
                  >
                    {loading ? (
                      <Loader2 className="h-4 w-4 text-white animate-spin" />
                    ) : (
                      <SendMatrixIcon className="w-[17px] h-[17px]" />
                    )}
                  </button>
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </motion.div>
  );
}
