import { GoogleGenAI, Type, ThinkingLevel, type GenerateContentResponse } from '@google/genai';
import type { PhishingDetectionStore } from './engine';
import {
  classifyImageWithXynaxdev,
  classifyTextWithXynaxdev,
  classifyUrlWithXynaxdev,
  type HuggingFaceModelPrediction,
} from './huggingface-ph5';

export type MultimodalMode =
  | 'text'
  | 'sms'
  | 'emails'
  | 'urls'
  | 'script'
  | 'images'
  | 'chat';

export type MultimodalProviderId =
  | 'gemini'
  | 'huggingface'
  | 'groq'
  | 'openrouter'
  | 'openai'
  | 'ollama';

export interface MultimodalProviderInfo {
  id: MultimodalProviderId;
  name: string;
  badge: string;
  configured: boolean;
  defaultModel: string;
  models: string[];
  supportsImages: boolean;
  envVarHint: string;
}

export interface MultimodalAnalyzeInput {
  mode: MultimodalMode;
  query: string;
  provider?: MultimodalProviderId;
  model?: string;
  file?: {
    buffer: Buffer;
    mimetype: string;
    originalname: string;
    size: number;
  } | null;
}

export interface MultimodalAnalyzeResult {
  mode: 'text' | 'sms' | 'email' | 'url' | 'script' | 'image' | 'fusion' | 'chat';
  intent?: 'chat' | 'url_check' | 'text_message' | 'script_check' | 'image_check';
  label?: 'benign' | 'phishing' | 'malware';
  phishing_score?: number;
  probs?: {
    benign: number;
    phishing: number;
    malware?: number;
  };
  url?: string;
  ocr?: string;
  detectedBrand?: string;
  explanation?: string;
  reply?: string;
  indicators?: string[];
  signals?: {
    nlp: number;
    url: number;
    visual: number;
    script?: number;
    ai: number;
    ensemble: number;
  };
  hfModels?: HuggingFaceModelPrediction[];
  latency_ms: number;
  model: string;
  provider: string;
}

export class MultimodalApiError extends Error {
  status: number;
  code?: string;

  constructor(message: string, status = 500, code?: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

const PRIMARY_MODEL = 'gemini-4-hydrogen';
const FALLBACK_MODEL = 'gemini-3.1-flash-lite';
let primaryCooldownUntil = 0;

export function getAvailableProviders(): MultimodalProviderInfo[] {
  return [
    {
      id: 'groq',
      name: 'Groq',
      badge: 'Free tier',
      configured: Boolean(process.env.GROQ_API_KEY?.trim()),
      defaultModel: 'qwen/qwen3-32b',
      models: ['qwen/qwen3-32b', 'llama-3.3-70b-versatile', 'meta-llama/llama-4-scout-17b-16e-instruct'],
      supportsImages: true,
      envVarHint: 'GROQ_API_KEY',
    },
    {
      id: 'gemini',
      name: 'Google Gemini',
      badge: 'Free tier',
      configured: Boolean(process.env.GEMINI_API_KEY?.trim()),
      defaultModel: PRIMARY_MODEL,
      models: [PRIMARY_MODEL, FALLBACK_MODEL],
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
      configured: Boolean(process.env.OPENROUTER_API_KEY?.trim()),
      defaultModel: 'qwen/qwen3-32b:free',
      models: ['qwen/qwen3-32b:free', 'google/gemma-3-27b-it:free', 'openai/gpt-4o-mini'],
      supportsImages: true,
      envVarHint: 'OPENROUTER_API_KEY',
    },
    {
      id: 'openai',
      name: 'OpenAI',
      badge: 'Paid only',
      configured: Boolean(process.env.OPENAI_API_KEY?.trim()),
      defaultModel: 'gpt-4o-mini',
      models: ['gpt-4o-mini', 'gpt-4.1-mini', 'gpt-4o'],
      supportsImages: true,
      envVarHint: 'OPENAI_API_KEY',
    },
    {
      id: 'ollama',
      name: 'Custom / Ollama',
      badge: 'Self-hosted',
      configured: Boolean(process.env.OLLAMA_BASE_URL?.trim()),
      defaultModel: 'llama3.2',
      models: ['llama3.2', 'qwen2.5:14b', 'llava'],
      supportsImages: true,
      envVarHint: 'OLLAMA_BASE_URL',
    },
  ];
}

function getGeminiClient(): GoogleGenAI {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  if (!apiKey) {
    throw new MultimodalApiError(
      'GEMINI_API_KEY is not configured. Please add your Gemini API key in Settings > Secrets.',
      503,
      'API_KEY_MISSING'
    );
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
}

function parseModelJsonResponse(rawText: string): Record<string, any> {
  const cleaned = rawText
    .trim()
    .replace(/^```(?:json)?\s*/i, '')
    .replace(/\s*```$/i, '')
    .trim();
  try {
    return JSON.parse(cleaned || '{}');
  } catch {
    const startIdx = cleaned.indexOf('{');
    const endIdx = cleaned.lastIndexOf('}');
    if (startIdx >= 0 && endIdx > startIdx) {
      return JSON.parse(cleaned.slice(startIdx, endIdx + 1));
    }
    throw new MultimodalApiError('AI provider returned malformed JSON output.', 502, 'INVALID_AI_JSON');
  }
}

function hasExternalProviderConfig(
  provider: Exclude<MultimodalProviderId, 'gemini' | 'huggingface'>
): boolean {
  if (provider === 'groq') return Boolean(process.env.GROQ_API_KEY?.trim());
  if (provider === 'openrouter') return Boolean(process.env.OPENROUTER_API_KEY?.trim());
  if (provider === 'openai') return Boolean(process.env.OPENAI_API_KEY?.trim());
  return Boolean(process.env.OLLAMA_BASE_URL?.trim());
}

async function callOpenAICompatibleProvider(params: {
  provider: Exclude<MultimodalProviderId, 'gemini' | 'huggingface'>;
  model: string;
  systemInstruction: string;
  userPrompt: string;
  image?: { mimeType: string; base64Data: string } | null;
}): Promise<{ parsed: Record<string, any>; providerLabel: string; modelUsed: string }> {
  const { provider, model, systemInstruction, userPrompt, image } = params;

  let endpoint = '';
  let apiKey = '';
  let providerLabel = '';
  const extraHeaders: Record<string, string> = {};

  if (provider === 'groq') {
    apiKey = process.env.GROQ_API_KEY?.trim() || '';
    endpoint = 'https://api.groq.com/openai/v1/chat/completions';
    providerLabel = 'Groq';
  } else if (provider === 'openrouter') {
    apiKey = process.env.OPENROUTER_API_KEY?.trim() || '';
    endpoint = 'https://openrouter.ai/api/v1/chat/completions';
    providerLabel = 'OpenRouter';
    extraHeaders['HTTP-Referer'] = process.env.APP_URL || 'http://localhost:3000';
    extraHeaders['X-Title'] = 'Phishing Detection & Prevention System';
  } else if (provider === 'openai') {
    apiKey = process.env.OPENAI_API_KEY?.trim() || '';
    endpoint = 'https://api.openai.com/v1/chat/completions';
    providerLabel = 'OpenAI';
  } else {
    const baseUrl = process.env.OLLAMA_BASE_URL?.trim() || '';
    endpoint = `${baseUrl.replace(/\/$/, '')}/v1/chat/completions`;
    apiKey = process.env.OLLAMA_API_KEY?.trim() || 'ollama';
    providerLabel = 'Custom / Ollama';
  }

  if (!apiKey) {
    throw new MultimodalApiError(
      `${providerLabel || provider} is not configured on the server.`,
      503,
      'PROVIDER_NOT_CONFIGURED'
    );
  }

  const userContent = image
    ? [
        { type: 'text', text: userPrompt },
        { type: 'image_url', image_url: { url: `data:${image.mimeType};base64,${image.base64Data}` } },
      ]
    : userPrompt;

  const res = await fetch(endpoint, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${apiKey}`,
      ...extraHeaders,
    },
    body: JSON.stringify({
      model,
      messages: [
        { role: 'system', content: `${systemInstruction}\nAlways respond strictly with valid JSON.` },
        { role: 'user', content: userContent },
      ],
      response_format: { type: 'json_object' },
      temperature: 0.1,
    }),
    signal: AbortSignal.timeout(20000),
  });

  if (!res.ok) {
    const errText = await res.text().catch(() => '');
    throw new MultimodalApiError(
      `${providerLabel} API error (${res.status}): ${errText.slice(0, 220) || res.statusText}`,
      res.status >= 400 && res.status < 600 ? res.status : 502,
      'UPSTREAM_PROVIDER_ERROR'
    );
  }

  const payload = (await res.json()) as any;
  const content = String(payload?.choices?.[0]?.message?.content || '{}');
  return {
    parsed: parseModelJsonResponse(content),
    providerLabel,
    modelUsed: String(payload?.model || model),
  };
}

function shouldFallbackToLite(err: any): boolean {
  const status = Number(err?.status || err?.code || 0);
  const name = String(err?.name || '');
  const msg = String(err?.message || '').toUpperCase();
  return (
    name === 'AbortError' ||
    name === 'TimeoutError' ||
    status === 429 ||
    status === 500 ||
    status === 502 ||
    status === 503 ||
    status === 504 ||
    msg.includes('UNAVAILABLE') ||
    msg.includes('RESOURCE_EXHAUSTED') ||
    msg.includes('HIGH DEMAND') ||
    msg.includes('ABORT') ||
    msg.includes('TIMEOUT')
  );
}

async function generateWithFallback(
  ai: GoogleGenAI,
  buildRequest: (model: string) => Parameters<typeof ai.models.generateContent>[0],
  preferredModel?: string
): Promise<{ response: GenerateContentResponse; modelUsed: string }> {
  const runModelWithRetry = async (modelName: string) => {
    const attempt = async () => {
      const req = buildRequest(modelName);
      const nextConfig: Record<string, unknown> = { ...(req.config || {}) };
      if ((modelName.includes('lite') || modelName === FALLBACK_MODEL) && 'thinkingConfig' in nextConfig) {
        delete nextConfig.thinkingConfig;
      }
      nextConfig.abortSignal = AbortSignal.timeout(14000);
      req.config = nextConfig;
      return ai.models.generateContent(req);
    };

    try {
      const response = await attempt();
      return { response, modelUsed: modelName };
    } catch (err: any) {
      const status = Number(err?.status || err?.code || 0);
      const name = String(err?.name || '');
      const msg = String(err?.message || '').toUpperCase();
      const isTransient =
        name === 'AbortError' ||
        name === 'TimeoutError' ||
        status === 500 ||
        status === 502 ||
        status === 503 ||
        status === 504 ||
        msg.includes('TIMEOUT') ||
        msg.includes('ABORT') ||
        msg.includes('UNAVAILABLE');
      if (!isTransient) {
        throw err;
      }
      await new Promise((r) => setTimeout(r, 400));
      const response = await attempt();
      return { response, modelUsed: modelName };
    }
  };

  const targetModel = (preferredModel || '').trim();
  if (targetModel && targetModel !== PRIMARY_MODEL) {
    return runModelWithRetry(targetModel);
  }

  const now = Date.now();
  if (now >= primaryCooldownUntil) {
    try {
      const primaryReq = buildRequest(PRIMARY_MODEL);
      primaryReq.config = {
        ...(primaryReq.config || {}),
        abortSignal: AbortSignal.timeout(8000),
      };
      const response = await ai.models.generateContent(primaryReq);
      return { response, modelUsed: PRIMARY_MODEL };
    } catch (primaryErr: any) {
      if (!shouldFallbackToLite(primaryErr)) {
        throw primaryErr;
      }
      primaryCooldownUntil = Date.now() + 5 * 60_000;
    }
  }

  return runModelWithRetry(FALLBACK_MODEL);
}

function mapGeminiError(err: any): MultimodalApiError {
  if (err instanceof MultimodalApiError) return err;
  let rawMsg = String(err?.message || err || 'Gemini API request failed');
  let status = Number(err?.status || 0);
  const name = String(err?.name || '');

  try {
    const parsed = JSON.parse(rawMsg);
    if (parsed?.error?.message) {
      rawMsg = String(parsed.error.message);
      if (!status && parsed.error.code) status = Number(parsed.error.code);
    }
  } catch {
    // rawMsg is already plain text
  }

  const upper = rawMsg.toUpperCase();

  if (name === 'AbortError' || name === 'TimeoutError' || upper.includes('ABORTED') || upper.includes('TIMEOUT')) {
    return new MultimodalApiError(
      'Gemini AI request timed out due to upstream latency. Please click Retry.',
      504,
      'GATEWAY_TIMEOUT'
    );
  }

  if (status === 403 || upper.includes('PERMISSION_DENIED') || (status === 400 && upper.includes('API_KEY_INVALID')) || upper.includes('API KEY NOT VALID')) {
    return new MultimodalApiError(
      'Gemini API authentication failed. Please verify your API key in Settings > Secrets.',
      status || 403,
      'API_KEY_INVALID'
    );
  }
  if (status === 429 || upper.includes('RESOURCE_EXHAUSTED')) {
    return new MultimodalApiError(
      'Gemini API rate limit or quota reached. Please wait briefly or select a billing-enabled API key in Settings > Secrets.',
      429,
      'RESOURCE_EXHAUSTED'
    );
  }
  if (status === 503 || upper.includes('UNAVAILABLE')) {
    return new MultimodalApiError(
      'Gemini AI service is temporarily experiencing high demand. Please retry in a few seconds.',
      503,
      'SERVICE_UNAVAILABLE'
    );
  }
  return new MultimodalApiError(rawMsg, status >= 400 && status < 600 ? status : 502, 'UPSTREAM_ERROR');
}

function normalizeProbs(
  raw: { benign?: number; phishing?: number; malware?: number } | undefined,
  includeMalware: boolean,
  fallbackVerdict: 'benign' | 'phishing' | 'malware'
): { benign: number; phishing: number; malware?: number } {
  let benign = Math.max(0, Number(raw?.benign ?? (fallbackVerdict === 'benign' ? 0.9 : 0.08)));
  let phishing = Math.max(0, Number(raw?.phishing ?? (fallbackVerdict === 'phishing' ? 0.9 : 0.08)));
  let malware = includeMalware
    ? Math.max(0, Number(raw?.malware ?? (fallbackVerdict === 'malware' ? 0.9 : 0.02)))
    : 0;

  const total = benign + phishing + malware;
  if (total <= 0) {
    return includeMalware
      ? { benign: 0.5, phishing: 0.5, malware: 0 }
      : { benign: 0.5, phishing: 0.5 };
  }

  benign = Number((benign / total).toFixed(4));
  phishing = Number((phishing / total).toFixed(4));
  if (includeMalware) {
    malware = Number(Math.max(0, 1 - benign - phishing).toFixed(4));
    return { benign, phishing, malware };
  }
  return { benign: Number((benign / (benign + phishing)).toFixed(4)), phishing: Number((phishing / (benign + phishing)).toFixed(4)) };
}

function alignVerdictWithProbs(
  rawVerdict: string,
  probs: { benign: number; phishing: number; malware?: number },
  includeMalware: boolean
): 'benign' | 'phishing' | 'malware' {
  const malwareProb = includeMalware ? probs.malware ?? 0 : 0;
  if (includeMalware && malwareProb > probs.benign && malwareProb >= probs.phishing) {
    return 'malware';
  }
  if (probs.phishing > probs.benign) {
    return 'phishing';
  }
  if (probs.benign > probs.phishing && probs.benign > malwareProb) {
    return 'benign';
  }
  if (rawVerdict === 'malware' && includeMalware) return 'malware';
  if (rawVerdict === 'phishing' || rawVerdict === 'malware') return 'phishing';
  return 'benign';
}

function calibrateIndicatorsAndSignals(params: {
  verdict: 'benign' | 'phishing' | 'malware';
  aiScore: number;
  mlScores: { ensemble: number; nlp: number; url: number; visual: number; script?: number };
  mlIndicators: string[];
  aiIndicators: string[];
  includeScript?: boolean;
  isImage?: boolean;
}): {
  indicators: string[];
  signals: { nlp: number; url: number; visual: number; script?: number; ai: number; ensemble: number };
} {
  const { verdict, aiScore, mlScores, mlIndicators, aiIndicators, includeScript, isImage } = params;
  const hasKnownIoc = mlIndicators.includes('known_threat_intel_ioc');

  if (verdict === 'benign' && !hasKnownIoc) {
    const cap = Math.max(0.04, Number((aiScore * 0.85).toFixed(3)));
    const nlp = Math.min(mlScores.nlp, cap);
    const url = Math.min(mlScores.url, Math.max(0.05, cap));
    const visual = isImage ? aiScore : Math.min(mlScores.visual, cap);
    const script = includeScript && mlScores.script !== undefined ? Math.min(mlScores.script, Math.max(0.05, cap)) : undefined;
    const ensemble = Number((Math.min(mlScores.ensemble, 0.12) * 0.2 + aiScore * 0.8).toFixed(3));
    return {
      indicators: [],
      signals: { nlp, url, visual, ...(script !== undefined ? { script } : {}), ai: aiScore, ensemble },
    };
  }

  const indicators = Array.from(new Set([...(mlIndicators || []), ...(aiIndicators || [])])).slice(0, 8);
  const ensemble = isImage
    ? Number((mlScores.ensemble * 0.25 + aiScore * 0.75).toFixed(3))
    : Number((mlScores.ensemble * 0.35 + aiScore * 0.65).toFixed(3));

  return {
    indicators,
    signals: {
      nlp: mlScores.nlp,
      url: mlScores.url,
      visual: isImage ? aiScore : mlScores.visual,
      ...(includeScript && mlScores.script !== undefined ? { script: mlScores.script } : {}),
      ai: aiScore,
      ensemble,
    },
  };
}

async function collectXynaxdevPredictions(params: {
  mode: MultimodalMode;
  query: string;
  targetUrl?: string;
}): Promise<HuggingFaceModelPrediction[]> {
  const { mode, query, targetUrl } = params;
  const tasks: Array<Promise<HuggingFaceModelPrediction | null>> = [];

  if (targetUrl) {
    tasks.push(classifyUrlWithXynaxdev(targetUrl));
  }
  if (mode !== 'urls' && mode !== 'images' && query.trim()) {
    tasks.push(classifyTextWithXynaxdev(query));
  }

  if (tasks.length === 0) return [];
  const resolved = await Promise.all(tasks);
  return resolved.filter((item): item is HuggingFaceModelPrediction => Boolean(item));
}

function synthesizeHuggingFaceAssessment(params: {
  mode: MultimodalMode;
  query: string;
  mlSignals: ReturnType<PhishingDetectionStore['evaluateMultimodalSignals']>;
  hfModels: HuggingFaceModelPrediction[];
  requestedModel: string;
}): {
  verdict: 'benign' | 'phishing' | 'malware';
  benignProb: number;
  phishingProb: number;
  malwareProb: number;
  indicators: string[];
  explanation: string;
  modelUsed: string;
} {
  const { mode, query, mlSignals, hfModels, requestedModel } = params;
  const urlModel = hfModels.find((m) => m.repoId === 'xynaxdev/ph5-url-distilbert');
  const textModel = hfModels.find((m) => m.repoId === 'xynaxdev/ph5-text-bert');

  const isUrlCleanAllowlist =
    Boolean(mlSignals.targetUrl) &&
    mlSignals.scores.url <= 0.1 &&
    mlSignals.indicators.length === 0;
  const isBenignOtpSms =
    mode === 'sms' &&
    !mlSignals.targetUrl &&
    /\b(?:otp|one[- ]time|verification\s+code|security\s+code|passcode|pin)\b/i.test(query) &&
    !/\b(?:suspended|locked|click\s+here|urgent|penalty|fine|customs|fee)\b/i.test(query);
  const isBenignCode =
    mode === 'script' &&
    mlSignals.scores.script <= 0.1 &&
    mlSignals.scores.url <= 0.15 &&
    mlSignals.indicators.length === 0;
  const isBenignNoThreatSignals =
    (mode === 'text' || mode === 'emails' || mode === 'sms') &&
    mlSignals.indicators.length === 0 &&
    mlSignals.scores.ensemble <= 0.1 &&
    mlSignals.scores.url <= 0.1 &&
    !/\b(?:seed\s*phrase|recovery\s*phrase|private\s*key|ssn|cvv)\b/i.test(query);

  let benignProb = 0.92;
  let phishingProb = 0.08;
  let malwareProb = 0;

  if (isUrlCleanAllowlist || isBenignOtpSms || isBenignCode) {
    benignProb = 0.96;
    phishingProb = 0.04;
    malwareProb = 0;
  } else if (mode === 'script' && mlSignals.scores.script >= 0.65) {
    malwareProb = Number(Math.min(0.98, mlSignals.scores.script).toFixed(4));
    phishingProb = Number((Math.max(0.01, (1 - malwareProb) * 0.25)).toFixed(4));
    benignProb = Number(Math.max(0.01, 1 - malwareProb - phishingProb).toFixed(4));
  } else if (urlModel && (mode === 'urls' || (requestedModel === 'xynaxdev/ph5-url-distilbert' && !textModel))) {
    const rawThreat = 1 - urlModel.probs.benign;
    if (mlSignals.scores.url <= 0.18 && mlSignals.indicators.length === 0 && rawThreat < 0.995) {
      benignProb = 0.88;
      phishingProb = 0.12;
    } else {
      const combinedUrlRisk = Math.max(mlSignals.scores.url, mlSignals.scores.ensemble);
      benignProb = Number((urlModel.probs.benign * 0.7 + (1 - combinedUrlRisk) * 0.3).toFixed(4));
      phishingProb = Number((urlModel.probs.phishing * 0.7 + combinedUrlRisk * 0.3).toFixed(4));
      malwareProb = Number((urlModel.probs.malware || 0).toFixed(4));
    }
  } else if (textModel) {
    const hasStrongDeterministicThreat =
      mlSignals.scores.ensemble >= 0.6 ||
      mlSignals.scores.nlp >= 0.66 ||
      mlSignals.scores.url >= 0.7 ||
      mlSignals.scores.script >= 0.65 ||
      mlSignals.indicators.some((ind) =>
        [
          'bec_financial_lure',
          'homoglyph_attack',
          'ip_literal_url',
          'credential_exfiltration_hook',
          'suspicious_shell_payload',
          'obfuscated_eval_execution',
        ].includes(ind)
      );

    if (isBenignNoThreatSignals && textModel.probs.phishing < 0.996) {
      benignProb = Number(Math.max(0.76, textModel.probs.benign * 0.4 + 0.6).toFixed(4));
      phishingProb = Number((1 - benignProb).toFixed(4));
    } else if (hasStrongDeterministicThreat) {
      const mlWeight = 0.82;
      const hfWeight = 1 - mlWeight;
      benignProb = Number((textModel.probs.benign * hfWeight + (1 - mlSignals.scores.ensemble) * mlWeight).toFixed(4));
      phishingProb = Number((textModel.probs.phishing * hfWeight + mlSignals.scores.ensemble * mlWeight).toFixed(4));
    } else {
      const mlWeight = mlSignals.indicators.length > 0 ? 0.55 : 0.4;
      const hfWeight = 1 - mlWeight;
      benignProb = Number((textModel.probs.benign * hfWeight + (1 - mlSignals.scores.ensemble) * mlWeight).toFixed(4));
      phishingProb = Number((textModel.probs.phishing * hfWeight + mlSignals.scores.ensemble * mlWeight).toFixed(4));
    }
  } else {
    phishingProb = Number(mlSignals.scores.ensemble.toFixed(4));
    benignProb = Number((1 - phishingProb).toFixed(4));
  }

  const includeMalware = mode === 'urls' || mode === 'script';
  const probs = normalizeProbs({ benign: benignProb, phishing: phishingProb, malware: malwareProb }, includeMalware, 'benign');
  const verdict = alignVerdictWithProbs(
    probs.malware && probs.malware >= probs.phishing && probs.malware > probs.benign
      ? 'malware'
      : probs.phishing > probs.benign
        ? 'phishing'
        : 'benign',
    probs,
    includeMalware
  );

  const usedModels = hfModels.map((m) => m.repoId).join(' + ') || 'xynaxdev/ph5-ensemble';
  const explanation =
    verdict === 'benign'
      ? `Verified as benign via Hugging Face ${usedModels} fused with domain and heuristic safeguards. No credible phishing or malware indicators were triggered.`
      : `Classified as ${verdict} via Hugging Face ${usedModels} (${Math.round((1 - probs.benign) * 100)}% risk).${
          mlSignals.indicators.length ? ` Matched signals: ${mlSignals.indicators.join(', ')}.` : ''
        }`;

  return {
    verdict,
    benignProb: probs.benign,
    phishingProb: probs.phishing,
    malwareProb: probs.malware || 0,
    indicators: verdict === 'benign' ? [] : mlSignals.indicators,
    explanation,
    modelUsed: requestedModel === 'xynaxdev/ph5-ensemble' ? usedModels : requestedModel,
  };
}

export async function runMultimodalAnalysis(
  input: MultimodalAnalyzeInput,
  store: PhishingDetectionStore
): Promise<MultimodalAnalyzeResult> {
  const start = performance.now();
  const mode = input.mode;
  const query = (input.query || '').trim();
  const file = input.file || null;
  const providerId: MultimodalProviderId = input.provider || 'gemini';
  const catalog = getAvailableProviders();
  const providerMeta = catalog.find((p) => p.id === providerId) || catalog.find((p) => p.id === 'gemini')!;
  const requestedModel = (input.model || '').trim() || providerMeta.defaultModel;

  if (mode === 'images' && !file) {
    throw new MultimodalApiError('Please upload or drop an image screenshot to analyze.', 400, 'BAD_INPUT');
  }
  if (mode !== 'images' && mode !== 'chat' && !query && !file) {
    throw new MultimodalApiError('Please provide content to analyze.', 400, 'BAD_INPUT');
  }
  if (mode === 'chat' && !query && !file) {
    throw new MultimodalApiError('Please enter a message or attach an image to chat.', 400, 'BAD_INPUT');
  }

  try {
    // Handle Chat mode first
    if (mode === 'chat') {
      if (file) {
        return await analyzeImageWithProvider({
          providerId,
          requestedModel,
          file,
          query,
          store,
          start,
          intent: 'image_check',
        });
      }

      const mlSignals = store.evaluateMultimodalSignals('chat', query);
      const hfModels = await collectXynaxdevPredictions({
        mode: 'chat',
        query,
        targetUrl: mlSignals.targetUrl,
      });

      let parsed: Record<string, any>;
      let modelUsed = requestedModel;
      let providerLabel = providerMeta.name;

      if (providerId === 'huggingface') {
        const looksLikeUrl = Boolean(mlSignals.targetUrl);
        const looksLikeScript =
          /<script|eval\(|atob\(|fetch\(|powershell|function\s+/i.test(query);
        const looksLikeQuestion =
          !looksLikeUrl &&
          !looksLikeScript &&
          (/\?$/.test(query.trim()) ||
            /^(?:hi|hello|hey|what|how|why|can|explain|help)\b/i.test(query.trim()));

        if (looksLikeQuestion) {
          parsed = {
            intent: 'chat',
            reply:
              'Hugging Face xynaxdev/ph5 neural models (ph5-url-distilbert and ph5-text-bert) are active. Paste any suspicious URL, email, SMS, or script to classify it directly.',
          };
        } else {
          const assessed = synthesizeHuggingFaceAssessment({
            mode: looksLikeUrl ? 'urls' : looksLikeScript ? 'script' : 'text',
            query,
            mlSignals,
            hfModels,
            requestedModel,
          });
          parsed = {
            intent: looksLikeUrl ? 'url_check' : looksLikeScript ? 'script_check' : 'text_message',
            verdict: assessed.verdict,
            benignProb: assessed.benignProb,
            phishingProb: assessed.phishingProb,
            malwareProb: assessed.malwareProb,
            detectedUrl: mlSignals.targetUrl,
            indicators: assessed.indicators,
            explanation: assessed.explanation,
          };
          modelUsed = assessed.modelUsed;
        }
        providerLabel = 'Hugging Face (xynaxdev)';
      } else {
        const chatSystemInstruction =
          'You are CyberGuardian, the senior cybersecurity analyst for a Real-Time AI/ML Phishing Detection System. ' +
          'Classify intent strictly as one of: "chat" (general greeting or cybersecurity question), "url_check" (the user pasted or asked about a URL/link), ' +
          '"script_check" (the user pasted code/script/HTML), or "text_message" (the user pasted an email, SMS, or suspicious message). ' +
          'If intent is "chat", provide a clear, concise 2-4 sentence answer in "reply". ' +
          'If intent is "url_check", "script_check", or "text_message", perform high-precision phishing/malware evaluation avoiding false positives on legitimate brands, official country TLDs, transactional OTP notices, or normal code. ' +
          'Treat preliminary ML/heuristic and Hugging Face xynaxdev scores as advisory only. Populate JSON with: intent, reply (if chat), verdict ("benign" | "phishing" | "malware"), benignProb (0-1), phishingProb (0-1), malwareProb (0-1), detectedUrl, indicators (string array, empty [] when benign), and explanation.';
        const chatUserPrompt =
          `User message:\n"""\n${query.slice(0, 6000)}\n"""\n\n` +
          `Preliminary ML/heuristic threat signals: ${JSON.stringify(mlSignals)}\n` +
          (hfModels.length ? `Hugging Face xynaxdev/ph5 model predictions: ${JSON.stringify(hfModels)}` : '');

        const runChatGemini = async () => {
          const ai = getGeminiClient();
          const res = await generateWithFallback(
            ai,
            (model) => ({
              model,
              contents: [{ text: chatUserPrompt }],
              config: {
                thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
                systemInstruction: chatSystemInstruction,
                responseMimeType: 'application/json',
                responseSchema: {
                  type: Type.OBJECT,
                  properties: {
                    intent: { type: Type.STRING, description: 'chat | url_check | text_message | script_check' },
                    reply: { type: Type.STRING, description: 'Conversational answer when intent is chat.' },
                    verdict: { type: Type.STRING, description: 'benign | phishing | malware' },
                    benignProb: { type: Type.NUMBER },
                    phishingProb: { type: Type.NUMBER },
                    malwareProb: { type: Type.NUMBER },
                    detectedUrl: { type: Type.STRING },
                    indicators: { type: Type.ARRAY, items: { type: Type.STRING } },
                    explanation: { type: Type.STRING },
                  },
                  required: ['intent'],
                },
              },
            }),
            providerId === 'gemini' ? requestedModel : undefined
          );
          return {
            parsed: parseModelJsonResponse(res.response.text ?? '{}'),
            modelUsed: res.modelUsed,
          };
        };

        const runChatHfFallback = (labelSuffix: string) => {
          const looksLikeUrl = Boolean(mlSignals.targetUrl);
          const looksLikeScript =
            /<script|eval\(|atob\(|fetch\(|powershell|function\s+/i.test(query);
          const looksLikeQuestion =
            !looksLikeUrl &&
            !looksLikeScript &&
            (/\?$/.test(query.trim()) ||
              /^(?:hi|hello|hey|what|how|why|can|explain|help)\b/i.test(query.trim()));

          if (looksLikeQuestion) {
            return {
              parsed: {
                intent: 'chat',
                reply:
                  'Hugging Face xynaxdev/ph5 neural models and heuristic checks are active. Paste any suspicious URL, email, SMS, or script to analyze it in real time.',
              },
              modelUsed: 'xynaxdev/ph5-ensemble',
              providerLabel: `Hugging Face (xynaxdev)${labelSuffix}`,
            };
          }

          const assessed = synthesizeHuggingFaceAssessment({
            mode: looksLikeUrl ? 'urls' : looksLikeScript ? 'script' : 'text',
            query,
            mlSignals,
            hfModels,
            requestedModel: 'xynaxdev/ph5-ensemble',
          });
          return {
            parsed: {
              intent: looksLikeUrl ? 'url_check' : looksLikeScript ? 'script_check' : 'text_message',
              verdict: assessed.verdict,
              benignProb: assessed.benignProb,
              phishingProb: assessed.phishingProb,
              malwareProb: assessed.malwareProb,
              detectedUrl: mlSignals.targetUrl,
              indicators: assessed.indicators,
              explanation: assessed.explanation,
            },
            modelUsed: assessed.modelUsed,
            providerLabel: `Hugging Face (xynaxdev)${labelSuffix}`,
          };
        };

        if (providerId === 'gemini') {
          try {
            const gem = await runChatGemini();
            parsed = gem.parsed;
            modelUsed = gem.modelUsed;
            providerLabel = 'Google Gemini';
          } catch {
            const hf = runChatHfFallback(' · Auto-Fallback');
            parsed = hf.parsed;
            modelUsed = hf.modelUsed;
            providerLabel = hf.providerLabel;
          }
        } else if (hasExternalProviderConfig(providerId)) {
          const ext = await callOpenAICompatibleProvider({
            provider: providerId,
            model: requestedModel,
            systemInstruction: chatSystemInstruction,
            userPrompt: chatUserPrompt,
          });
          parsed = ext.parsed;
          modelUsed = ext.modelUsed;
          providerLabel = ext.providerLabel;
        } else {
          try {
            const gem = await runChatGemini();
            parsed = gem.parsed;
            modelUsed = gem.modelUsed;
            providerLabel = `Google Gemini · Auto-Fallback (${providerMeta.name})`;
          } catch {
            const hf = runChatHfFallback(` · Auto-Fallback (${providerMeta.name})`);
            parsed = hf.parsed;
            modelUsed = hf.modelUsed;
            providerLabel = hf.providerLabel;
          }
        }
      }

      const intent = (['chat', 'url_check', 'text_message', 'script_check'].includes(parsed.intent)
        ? parsed.intent
        : 'chat') as 'chat' | 'url_check' | 'text_message' | 'script_check';
      const latency_ms = Math.max(1, Math.round(performance.now() - start));

      if (intent === 'chat') {
        return {
          mode: 'chat',
          intent: 'chat',
          reply:
            parsed.reply ||
            parsed.explanation ||
            'Paste any suspicious URL, email, SMS, script, or upload a screenshot and I will analyze it in real time.',
          ...(hfModels.length ? { hfModels } : {}),
          latency_ms,
          model: modelUsed,
          provider: providerLabel,
        };
      }

      const includeMalware = intent === 'url_check' || intent === 'script_check';
      const rawVerdict = String(parsed.verdict || 'benign').toLowerCase();
      const provisionalVerdict: 'benign' | 'phishing' | 'malware' =
        rawVerdict === 'malware' && includeMalware
          ? 'malware'
          : rawVerdict === 'phishing' || rawVerdict === 'malware'
            ? 'phishing'
            : 'benign';

      const probs = normalizeProbs(
        {
          benign: parsed.benignProb,
          phishing: parsed.phishingProb,
          malware: parsed.malwareProb,
        },
        includeMalware,
        provisionalVerdict
      );
      const verdict = alignVerdictWithProbs(rawVerdict, probs, includeMalware);
      const aiScore = Number((1 - probs.benign).toFixed(3));
      const calibrated = calibrateIndicatorsAndSignals({
        verdict,
        aiScore,
        mlScores: mlSignals.scores,
        mlIndicators: mlSignals.indicators || [],
        aiIndicators: (parsed.indicators as string[]) || [],
        includeScript: intent === 'script_check',
      });
      const analyzedUrl = parsed.detectedUrl || mlSignals.targetUrl || undefined;

      store.recordMultimodalScan({
        mode: intent === 'url_check' ? 'urls' : intent === 'script_check' ? 'script' : 'text',
        label: verdict,
        confidence: Math.max(probs.phishing, probs.malware || 0, probs.benign),
        targetLabel: analyzedUrl || query,
        processingTimeMs: latency_ms,
        indicators: calibrated.indicators,
      });

      return {
        mode: intent === 'url_check' ? 'url' : intent === 'script_check' ? 'script' : 'text',
        intent,
        label: verdict,
        phishing_score: aiScore,
        probs,
        url: analyzedUrl,
        explanation: parsed.explanation || parsed.reply || '',
        indicators: calibrated.indicators,
        signals: calibrated.signals,
        ...(hfModels.length ? { hfModels } : {}),
        latency_ms,
        model: modelUsed,
        provider: providerLabel,
      };
    }

    // Handle Image mode
    if (mode === 'images' && file) {
      return await analyzeImageWithProvider({
        providerId,
        requestedModel,
        file,
        query,
        store,
        start,
      });
    }

    // Handle Text, SMS, Emails, URLs, Script modes
    const mlSignals = store.evaluateMultimodalSignals(mode, query);
    const hfModels = await collectXynaxdevPredictions({
      mode,
      query,
      targetUrl: mlSignals.targetUrl,
    });
    const includeMalware = mode === 'urls' || mode === 'script';

    const modeInstructions: Record<string, string> = {
      urls:
        'Mode: URL analysis. Inspect domain structure, homoglyphs, typosquatting, suspicious TLDs, credential-harvesting paths, or malware payload hosting. ' +
        'Official domains and international brand TLDs (google.co.uk, github.com, github.io, amazon.de, microsoftonline.com, docs.python.org, wikipedia.org, etc.) are BENIGN — NEVER mark official sites as phishing merely for query params or /login paths.',
      emails:
        'Mode: Email analysis. Inspect sender/header hints (SPF/DKIM/DMARC/Reply-To mismatches), BEC lures, fake invoices, urgency coercion, brand spoofing, and embedded suspicious links. Normal workplace, newsletter, or receipt emails without deceptive links or coercion are BENIGN.',
      sms:
        'Mode: SMS (Smishing) analysis. Legitimate 2FA/OTP codes ("Your verification code is 123456. Do not share this code with anyone.") and normal alerts without suspicious external links MUST be classified as BENIGN. Flag delivery/bank/tax smishing lures with malicious domains.',
      script:
        'Mode: Script / Code analysis. Detect obfuscation (eval/atob/base64), HTML smuggling, hidden credential exfiltration to external domains, keyloggers, or PowerShell/shell droppers. Standard application code (such as fetch("/api/auth/login") or React form handlers) is BENIGN.',
      text:
        'Mode: General suspicious text/message analysis. Evaluate social engineering, impersonation, urgency traps, credential solicitation, and embedded links without flagging ordinary benign messages.',
    };

    const systemInstruction =
      'You are CyberGuardian, the senior multimodal threat verification engine. ' +
      'Combine semantic reasoning with advisory heuristic and Hugging Face xynaxdev/ph5 model signals to return a calibrated, zero-false-positive JSON assessment. ' +
      'Never mark genuinely benign URLs, transactional OTP SMS, normal emails, or legitimate source code as phishing/malware. ' +
      'Return JSON with keys: verdict (' +
      (includeMalware ? '"benign" | "phishing" | "malware"' : '"benign" | "phishing"') +
      '), benignProb (0-1), phishingProb (0-1), malwareProb (0-1), explanation (1-2 summary sentences + 2-3 short bullet points), and indicators (short snake_case tags when a threat exists, or [] when benign).';
    const userPrompt =
      `${modeInstructions[mode] || modeInstructions.text}\n\n` +
      `Input content:\n"""\n${query.slice(0, 12000)}\n"""\n\n` +
      `Preliminary ML/heuristic signals (advisory only): ${JSON.stringify(mlSignals)}\n` +
      (hfModels.length ? `Hugging Face xynaxdev/ph5 model predictions (advisory): ${JSON.stringify(hfModels)}` : '');

    let parsed: Record<string, any>;
    let modelUsed = requestedModel;
    let providerLabel = providerMeta.name;

    const runTextGemini = async () => {
      const ai = getGeminiClient();
      const res = await generateWithFallback(
        ai,
        (model) => ({
          model,
          contents: [{ text: userPrompt }],
          config: {
            thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
            systemInstruction,
            responseMimeType: 'application/json',
            responseSchema: {
              type: Type.OBJECT,
              properties: {
                verdict: {
                  type: Type.STRING,
                  description: includeMalware ? 'benign | phishing | malware' : 'benign | phishing',
                },
                benignProb: { type: Type.NUMBER, description: 'Probability from 0.0 to 1.0' },
                phishingProb: { type: Type.NUMBER, description: 'Probability from 0.0 to 1.0' },
                malwareProb: { type: Type.NUMBER, description: 'Probability from 0.0 to 1.0 (0 if not malware)' },
                explanation: { type: Type.STRING },
                indicators: { type: Type.ARRAY, items: { type: Type.STRING } },
              },
              required: ['verdict', 'benignProb', 'phishingProb', 'explanation'],
            },
          },
        }),
        providerId === 'gemini' ? requestedModel : undefined
      );
      return {
        parsed: parseModelJsonResponse(res.response.text ?? '{}'),
        modelUsed: res.modelUsed,
      };
    };

    if (providerId === 'huggingface') {
      const assessed = synthesizeHuggingFaceAssessment({
        mode,
        query,
        mlSignals,
        hfModels,
        requestedModel,
      });
      parsed = assessed;
      modelUsed = assessed.modelUsed;
      providerLabel = 'Hugging Face (xynaxdev)';
    } else if (providerId === 'gemini') {
      try {
        const gem = await runTextGemini();
        parsed = gem.parsed;
        modelUsed = gem.modelUsed;
        providerLabel = 'Google Gemini';
      } catch {
        const assessed = synthesizeHuggingFaceAssessment({
          mode,
          query,
          mlSignals,
          hfModels,
          requestedModel: 'xynaxdev/ph5-ensemble',
        });
        parsed = assessed;
        modelUsed = assessed.modelUsed;
        providerLabel = 'Hugging Face (xynaxdev) · Auto-Fallback';
      }
    } else if (hasExternalProviderConfig(providerId)) {
      const ext = await callOpenAICompatibleProvider({
        provider: providerId,
        model: requestedModel,
        systemInstruction,
        userPrompt,
      });
      parsed = ext.parsed;
      modelUsed = ext.modelUsed;
      providerLabel = ext.providerLabel;
    } else {
      try {
        const gem = await runTextGemini();
        parsed = gem.parsed;
        modelUsed = gem.modelUsed;
        providerLabel = `Google Gemini · Auto-Fallback (${providerMeta.name})`;
      } catch {
        const assessed = synthesizeHuggingFaceAssessment({
          mode,
          query,
          mlSignals,
          hfModels,
          requestedModel: 'xynaxdev/ph5-ensemble',
        });
        parsed = assessed;
        modelUsed = assessed.modelUsed;
        providerLabel = `Hugging Face (xynaxdev) · Auto-Fallback (${providerMeta.name})`;
      }
    }

    const rawVerdict = String(parsed.verdict || 'benign').toLowerCase();
    const provisionalVerdict: 'benign' | 'phishing' | 'malware' =
      rawVerdict === 'malware' && includeMalware
        ? 'malware'
        : rawVerdict === 'phishing' || rawVerdict === 'malware'
          ? 'phishing'
          : 'benign';

    const probs = normalizeProbs(
      {
        benign: parsed.benignProb,
        phishing: parsed.phishingProb,
        malware: parsed.malwareProb,
      },
      includeMalware,
      provisionalVerdict
    );

    const verdict = alignVerdictWithProbs(rawVerdict, probs, includeMalware);
    const aiScore = Number((1 - probs.benign).toFixed(3));
    const calibrated = calibrateIndicatorsAndSignals({
      verdict,
      aiScore,
      mlScores: mlSignals.scores,
      mlIndicators: mlSignals.indicators || [],
      aiIndicators: (parsed.indicators as string[]) || [],
      includeScript: mode === 'script',
    });

    const latency_ms = Math.max(1, Math.round(performance.now() - start));
    const analyzedUrl = mode === 'urls' ? mlSignals.targetUrl || query : mlSignals.targetUrl || undefined;

    store.recordMultimodalScan({
      mode,
      label: verdict,
      confidence: Math.max(probs.phishing, probs.malware || 0, probs.benign),
      targetLabel: analyzedUrl || query,
      processingTimeMs: latency_ms,
      indicators: calibrated.indicators,
    });

    const responseMode: MultimodalAnalyzeResult['mode'] =
      mode === 'emails'
        ? 'email'
        : mode === 'urls'
          ? 'url'
          : mode === 'images'
            ? 'image'
            : mode;

    return {
      mode: responseMode,
      label: verdict,
      phishing_score: aiScore,
      probs,
      url: analyzedUrl,
      explanation: String(parsed.explanation || '').trim(),
      indicators: calibrated.indicators,
      signals: calibrated.signals,
      ...(hfModels.length ? { hfModels } : {}),
      latency_ms,
      model: modelUsed,
      provider: providerLabel,
    };
  } catch (err) {
    throw mapGeminiError(err);
  }
}

async function analyzeImageWithProvider(params: {
  providerId: MultimodalProviderId;
  requestedModel: string;
  file: NonNullable<MultimodalAnalyzeInput['file']>;
  query: string;
  store: PhishingDetectionStore;
  start: number;
  intent?: 'image_check';
}): Promise<MultimodalAnalyzeResult> {
  const { providerId, requestedModel, file, query, store, start, intent } = params;
  const allowedMime = file.mimetype?.startsWith('image/') ? file.mimetype : 'image/png';
  const base64Data = file.buffer.toString('base64');

  const imagePrompt =
    'Analyze this uploaded screenshot/image for phishing, credential harvesting, brand impersonation, fake security alerts, or malicious QR lures.\n' +
    (query ? `User context/question: "${query}"\n` : '') +
    'Extract all clearly visible text into "ocr" (use empty string "" if no readable text is present). ' +
    'NEVER invent brands, URLs, or login forms that are not visibly present in the image.';
  const imageSystemInstruction =
    'You are CyberGuardian, a multimodal visual phishing and OCR security inspector. ' +
    'Inspect screenshots strictly for genuine visual cues: fake login forms, brand logo impersonation, spoofed browser address bars, urgency scams, or malicious QR codes. ' +
    'If the image is a normal non-phishing photo or contains no deceptive text/UI, mark verdict as "benign" and explain honestly what is observed. ' +
    'Return JSON with keys: verdict ("benign" | "phishing"), benignProb (0-1), phishingProb (0-1), ocr (string), detectedBrand (string), indicators (string[], empty [] when benign), and explanation (1-2 summary sentences + 2-3 short bullet points).';

  let parsed: Record<string, any>;
  let modelUsed = requestedModel;
  let providerLabel = 'Google Gemini';

  const hfVisionPromise = classifyImageWithXynaxdev(file.buffer);

  const extractNonMetadataImageUrls = (buf: Buffer): string[] => {
    const ascii = buf.subarray(0, 128 * 1024).toString('latin1');
    const matches = ascii.match(/https?:\/\/[a-z0-9.-]+\.[a-z]{2,}[^\s"'<>\x00-\x1f]{0,140}/gi) || [];
    const metadataHosts = /(?:w3\.org|ns\.adobe\.com|adobe\.com|purl\.org|schema\.org|openxmlformats\.org|iptc\.org|creativecommons\.org|inkscape\.org)/i;
    return Array.from(new Set(matches.filter((u) => !metadataHosts.test(u)))).slice(0, 5);
  };

  const buildImageFallbackAssessment = async (
    hfVision: HuggingFaceModelPrediction | null,
    label: string
  ): Promise<{
    parsed: Record<string, any>;
    modelUsed: string;
    providerLabel: string;
  }> => {
    const embeddedUrls = extractNonMetadataImageUrls(file.buffer);
    const combinedContext = [query, ...embeddedUrls].filter(Boolean).join('\n').trim();
    const contextSignals = combinedContext ? store.evaluateMultimodalSignals('text', combinedContext) : null;
    const hfContextText = combinedContext ? await classifyTextWithXynaxdev(combinedContext) : null;

    let benignProb = hfVision ? hfVision.probs.benign : 0.91;
    let phishingProb = hfVision ? hfVision.probs.phishing : 0.09;
    const indicators: string[] = [];

    if (hfVision && hfVision.label === 'phishing') {
      indicators.push('visual_brand_impersonation');
    }

    if (contextSignals) {
      const strongContextThreat =
        contextSignals.scores.ensemble >= 0.58 ||
        contextSignals.scores.url >= 0.68 ||
        contextSignals.scores.nlp >= 0.7;

      if (strongContextThreat) {
        const contextRisk = Math.max(
          contextSignals.scores.ensemble,
          hfContextText ? hfContextText.probs.phishing : 0
        );
        phishingProb = Number(Math.max(phishingProb, contextRisk, 0.78).toFixed(4));
        benignProb = Number((1 - phishingProb).toFixed(4));
        indicators.push(...contextSignals.indicators);
      }
    }

    const verdict = phishingProb > benignProb ? 'phishing' : 'benign';
    const explanation = hfVision
      ? `Classified as ${verdict} via Hugging Face xynaxdev/ph5-image-resnet50 (${Math.round(phishingProb * 100)}% phishing risk).${
          indicators.length ? ` Matched signals: ${Array.from(new Set(indicators)).join(', ')}.` : ''
        }`
      : verdict === 'phishing'
        ? `Classified as phishing (${Math.round(phishingProb * 100)}% risk) based on extracted context and URL indicators: ${Array.from(new Set(indicators)).join(', ')}.`
        : `No phishing URLs, deceptive credential lures, or malicious context detected in the uploaded image (${file.originalname || 'image'}, ${Math.max(1, Math.round(file.buffer.length / 1024))} KB).`;

    return {
      parsed: {
        verdict,
        benignProb,
        phishingProb,
        ocr: embeddedUrls.join(' '),
        detectedBrand: '',
        indicators: verdict === 'benign' ? [] : Array.from(new Set(indicators)),
        explanation,
      },
      modelUsed: hfVision ? 'xynaxdev/ph5-image-resnet50' : 'xynaxdev/ph5-visual-heuristic',
      providerLabel: label,
    };
  };

  if (providerId !== 'gemini' && providerId !== 'huggingface' && hasExternalProviderConfig(providerId)) {
    const ext = await callOpenAICompatibleProvider({
      provider: providerId,
      model: requestedModel,
      systemInstruction: imageSystemInstruction,
      userPrompt: imagePrompt,
      image: { mimeType: allowedMime, base64Data },
    });
    parsed = ext.parsed;
    modelUsed = ext.modelUsed;
    providerLabel = ext.providerLabel;
  } else {
    const hfVision = await hfVisionPromise;
    if (providerId === 'huggingface' && hfVision) {
      const fb = await buildImageFallbackAssessment(hfVision, 'Hugging Face (xynaxdev)');
      parsed = fb.parsed;
      modelUsed = fb.modelUsed;
      providerLabel = fb.providerLabel;
    } else {
      try {
        const ai = getGeminiClient();
        const res = await generateWithFallback(
          ai,
          (model) => ({
            model,
            contents: {
              parts: [
                {
                  inlineData: {
                    mimeType: allowedMime,
                    data: base64Data,
                  },
                },
                {
                  text: imagePrompt,
                },
              ],
            },
            config: {
              thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
              systemInstruction: imageSystemInstruction,
              responseMimeType: 'application/json',
              responseSchema: {
                type: Type.OBJECT,
                properties: {
                  verdict: { type: Type.STRING, description: 'benign | phishing' },
                  benignProb: { type: Type.NUMBER },
                  phishingProb: { type: Type.NUMBER },
                  ocr: { type: Type.STRING, description: 'Visible text extracted from image, or empty string if none.' },
                  detectedBrand: { type: Type.STRING, description: 'Impersonated brand name if detected, else empty string.' },
                  indicators: { type: Type.ARRAY, items: { type: Type.STRING } },
                  explanation: { type: Type.STRING },
                },
                required: ['verdict', 'benignProb', 'phishingProb', 'ocr', 'explanation'],
              },
            },
          }),
          providerId === 'gemini' ? requestedModel : undefined
        );
        parsed = parseModelJsonResponse(res.response.text ?? '{}');
        modelUsed = providerId === 'huggingface' ? `${res.modelUsed} + xynaxdev/ph5` : res.modelUsed;
        providerLabel =
          providerId === 'huggingface'
            ? 'Hugging Face (xynaxdev) + Gemini Vision'
            : providerId === 'gemini'
              ? 'Google Gemini'
              : `Google Gemini · Auto-Fallback (${providerId})`;
      } catch {
        const fallbackLabel =
          providerId === 'huggingface'
            ? 'Hugging Face (xynaxdev)'
            : providerId === 'gemini'
              ? 'Hugging Face (xynaxdev) · Auto-Fallback'
              : `Hugging Face (xynaxdev) · Auto-Fallback (${providerId})`;
        const fb = await buildImageFallbackAssessment(hfVision, fallbackLabel);
        parsed = fb.parsed;
        modelUsed = fb.modelUsed;
        providerLabel = fb.providerLabel;
      }
    }
  }

  const hfVision = await hfVisionPromise;
  const ocrText = String(parsed.ocr || '').trim();
  const [textSignals, hfOcrModel] = await Promise.all([
    Promise.resolve(ocrText ? store.evaluateMultimodalSignals('text', ocrText) : null),
    ocrText ? classifyTextWithXynaxdev(ocrText) : Promise.resolve(null),
  ]);
  const hfModels = [hfVision, hfOcrModel].filter((item): item is HuggingFaceModelPrediction => Boolean(item));

  const rawVerdict = String(parsed.verdict || 'benign').toLowerCase();
  const provisionalVerdict: 'benign' | 'phishing' = rawVerdict === 'phishing' ? 'phishing' : 'benign';
  const probs = normalizeProbs(
    { benign: parsed.benignProb, phishing: parsed.phishingProb },
    false,
    provisionalVerdict
  );
  const verdict = alignVerdictWithProbs(rawVerdict, probs, false) as 'benign' | 'phishing';
  const aiScore = Number((1 - probs.benign).toFixed(3));
  const calibrated = calibrateIndicatorsAndSignals({
    verdict,
    aiScore,
    mlScores: textSignals?.scores ?? { ensemble: aiScore, nlp: 0, url: 0, visual: aiScore },
    mlIndicators: textSignals?.indicators || [],
    aiIndicators: (parsed.indicators as string[]) || [],
    isImage: true,
  });
  const latency_ms = Math.max(1, Math.round(performance.now() - start));

  store.recordMultimodalScan({
    mode: 'images',
    label: verdict,
    confidence: Math.max(probs.phishing, probs.benign),
    targetLabel: parsed.detectedBrand ? `${parsed.detectedBrand} screenshot (${file.originalname})` : file.originalname || 'uploaded-screenshot',
    processingTimeMs: latency_ms,
    indicators: calibrated.indicators,
  });

  return {
    mode: 'image',
    ...(intent ? { intent } : {}),
    label: verdict,
    phishing_score: aiScore,
    probs,
    ocr: ocrText || undefined,
    detectedBrand: verdict !== 'benign' && parsed.detectedBrand ? parsed.detectedBrand : undefined,
    explanation: String(parsed.explanation || '').trim(),
    indicators: calibrated.indicators,
    signals: calibrated.signals,
    ...(hfModels.length ? { hfModels } : {}),
    latency_ms,
    model: modelUsed,
    provider: providerLabel,
  };
}
