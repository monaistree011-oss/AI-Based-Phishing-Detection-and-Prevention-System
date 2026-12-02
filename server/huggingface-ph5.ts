import path from 'node:path';
import { pipeline, env } from '@huggingface/transformers';

// Persist downloaded xynaxdev ONNX weights across server restarts
env.cacheDir = path.resolve(process.cwd(), '.hf-cache');

export interface HuggingFaceModelPrediction {
  repoId: 'xynaxdev/ph5-url-distilbert' | 'xynaxdev/ph5-text-bert' | 'xynaxdev/ph5-image-resnet50';
  task: 'url-classification' | 'text-classification' | 'image-classification';
  label: 'benign' | 'phishing' | 'malware';
  probs: {
    benign: number;
    phishing: number;
    malware?: number;
  };
  latencyMs: number;
  runtime: 'onnx-local' | 'hf-inference-router';
}

export interface HuggingFaceModelStatus {
  repoId: string;
  url: string;
  task: string;
  runtime: 'onnx-local' | 'hf-inference-router';
  status: 'ready' | 'loading' | 'requires_hf_token' | 'error';
  error?: string;
}

type TextClassifierFn = (
  text: string,
  options?: { top_k?: number; max_length?: number; truncation?: boolean }
) => Promise<Array<{ label: string; score: number }>>;

let urlPipelinePromise: Promise<TextClassifierFn> | null = null;
let textPipelinePromise: Promise<TextClassifierFn> | null = null;

const modelState: Record<string, { status: HuggingFaceModelStatus['status']; error?: string }> = {
  'xynaxdev/ph5-url-distilbert': { status: 'loading' },
  'xynaxdev/ph5-text-bert': { status: 'loading' },
  'xynaxdev/ph5-image-resnet50': {
    status: process.env.HF_TOKEN?.trim() || process.env.HUGGINGFACE_API_KEY?.trim() ? 'ready' : 'requires_hf_token',
  },
};

function getUrlPipeline(): Promise<TextClassifierFn> {
  if (!urlPipelinePromise) {
    modelState['xynaxdev/ph5-url-distilbert'] = { status: 'loading' };
    urlPipelinePromise = (pipeline('text-classification', 'xynaxdev/ph5-url-distilbert', {
      subfolder: '',
      model_file_name: 'model_quantized',
    }) as Promise<unknown>)
      .then((fn) => {
        modelState['xynaxdev/ph5-url-distilbert'] = { status: 'ready' };
        return fn as TextClassifierFn;
      })
      .catch((err: any) => {
        modelState['xynaxdev/ph5-url-distilbert'] = {
          status: 'error',
          error: String(err?.message || 'Failed to load xynaxdev/ph5-url-distilbert'),
        };
        urlPipelinePromise = null;
        throw err;
      });
  }
  return urlPipelinePromise;
}

function getTextPipeline(): Promise<TextClassifierFn> {
  if (!textPipelinePromise) {
    modelState['xynaxdev/ph5-text-bert'] = { status: 'loading' };
    textPipelinePromise = (pipeline('text-classification', 'xynaxdev/ph5-text-bert', {
      subfolder: '',
      model_file_name: 'model_quantized',
    }) as Promise<unknown>)
      .then((fn) => {
        modelState['xynaxdev/ph5-text-bert'] = { status: 'ready' };
        return fn as TextClassifierFn;
      })
      .catch((err: any) => {
        modelState['xynaxdev/ph5-text-bert'] = {
          status: 'error',
          error: String(err?.message || 'Failed to load xynaxdev/ph5-text-bert'),
        };
        textPipelinePromise = null;
        throw err;
      });
  }
  return textPipelinePromise;
}

export function warmupXynaxdevModels(): void {
  // Warm up in background without blocking HTTP server startup
  void getUrlPipeline().catch(() => {});
  void getTextPipeline().catch(() => {});
}

export function getXynaxdevModelStatus(): HuggingFaceModelStatus[] {
  const hasHfToken = Boolean(process.env.HF_TOKEN?.trim() || process.env.HUGGINGFACE_API_KEY?.trim());
  modelState['xynaxdev/ph5-image-resnet50'] = {
    status: hasHfToken ? 'ready' : 'requires_hf_token',
  };

  return [
    {
      repoId: 'xynaxdev/ph5-url-distilbert',
      url: 'https://huggingface.co/xynaxdev/ph5-url-distilbert',
      task: 'URL Phishing & Malware Classification (DistilBERT ONNX)',
      runtime: 'onnx-local',
      status: modelState['xynaxdev/ph5-url-distilbert'].status,
      error: modelState['xynaxdev/ph5-url-distilbert'].error,
    },
    {
      repoId: 'xynaxdev/ph5-text-bert',
      url: 'https://huggingface.co/xynaxdev/ph5-text-bert',
      task: 'Text, Email & SMS Social Engineering Classification (BERT-base ONNX)',
      runtime: 'onnx-local',
      status: modelState['xynaxdev/ph5-text-bert'].status,
      error: modelState['xynaxdev/ph5-text-bert'].error,
    },
    {
      repoId: 'xynaxdev/ph5-image-resnet50',
      url: 'https://huggingface.co/xynaxdev/ph5-image-resnet50',
      task: 'Webpage Brand Impersonation Vision Classifier (ResNet-50)',
      runtime: 'hf-inference-router',
      status: modelState['xynaxdev/ph5-image-resnet50'].status,
    },
  ];
}

async function withOptionalTimeout<T>(promise: Promise<T>, timeoutMs: number): Promise<T | null> {
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<null>((resolve) => {
        timer = setTimeout(() => resolve(null), timeoutMs);
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export async function classifyUrlWithXynaxdev(
  url: string,
  options?: { waitMs?: number }
): Promise<HuggingFaceModelPrediction | null> {
  const cleanUrl = (url || '').trim();
  if (!cleanUrl) return null;

  const start = performance.now();
  const waitMs = options?.waitMs ?? (modelState['xynaxdev/ph5-url-distilbert'].status === 'ready' ? 5000 : 2500);

  try {
    const clf = await withOptionalTimeout(getUrlPipeline(), waitMs);
    if (!clf) return null;

    const scores = await clf(cleanUrl, { top_k: 3, max_length: 64, truncation: true });
    let benign = 0;
    let phishing = 0;
    let malware = 0;
    for (const item of scores) {
      if (item.label === 'LABEL_0') benign = item.score;
      else if (item.label === 'LABEL_1') phishing = item.score;
      else if (item.label === 'LABEL_2') malware = item.score;
    }

    const total = benign + phishing + malware || 1;
    benign = Number((benign / total).toFixed(4));
    phishing = Number((phishing / total).toFixed(4));
    malware = Number((malware / total).toFixed(4));

    let label: 'benign' | 'phishing' | 'malware' = 'benign';
    if (malware > benign && malware >= phishing) label = 'malware';
    else if (phishing > benign) label = 'phishing';

    return {
      repoId: 'xynaxdev/ph5-url-distilbert',
      task: 'url-classification',
      label,
      probs: { benign, phishing, malware },
      latencyMs: Math.max(1, Math.round(performance.now() - start)),
      runtime: 'onnx-local',
    };
  } catch {
    return null;
  }
}

export async function classifyTextWithXynaxdev(
  text: string,
  options?: { waitMs?: number }
): Promise<HuggingFaceModelPrediction | null> {
  const cleanText = (text || '').trim();
  if (!cleanText) return null;

  const start = performance.now();
  const waitMs = options?.waitMs ?? (modelState['xynaxdev/ph5-text-bert'].status === 'ready' ? 5000 : 2500);

  try {
    const clf = await withOptionalTimeout(getTextPipeline(), waitMs);
    if (!clf) return null;

    const scores = await clf(cleanText.slice(0, 2000), { top_k: 2, max_length: 256, truncation: true });
    let benign = 0;
    let phishing = 0;
    for (const item of scores) {
      if (item.label === 'LABEL_0') benign = item.score;
      else if (item.label === 'LABEL_1') phishing = item.score;
    }

    const total = benign + phishing || 1;
    benign = Number((benign / total).toFixed(4));
    phishing = Number((phishing / total).toFixed(4));

    return {
      repoId: 'xynaxdev/ph5-text-bert',
      task: 'text-classification',
      label: phishing > benign ? 'phishing' : 'benign',
      probs: { benign, phishing },
      latencyMs: Math.max(1, Math.round(performance.now() - start)),
      runtime: 'onnx-local',
    };
  } catch {
    return null;
  }
}

export async function classifyImageWithXynaxdev(
  imageBuffer: Buffer
): Promise<HuggingFaceModelPrediction | null> {
  const hfToken = process.env.HF_TOKEN?.trim() || process.env.HUGGINGFACE_API_KEY?.trim();
  if (!hfToken || !imageBuffer?.length) return null;

  const start = performance.now();
  try {
    const res = await fetch(
      'https://router.huggingface.co/hf-inference/models/xynaxdev/ph5-image-resnet50',
      {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${hfToken}`,
          'Content-Type': 'application/octet-stream',
        },
        body: new Uint8Array(imageBuffer),
        signal: AbortSignal.timeout(8000),
      }
    );
    if (!res.ok) return null;

    const data = (await res.json()) as Array<{ label?: string; score?: number }>;
    if (!Array.isArray(data) || data.length === 0) return null;

    let benign = 0;
    let phishing = 0;
    for (const item of data) {
      const lbl = String(item.label || '').toLowerCase();
      const score = Number(item.score || 0);
      if (lbl.includes('phish') || lbl === 'label_1' || lbl === '1') {
        phishing = Math.max(phishing, score);
      } else if (lbl.includes('benign') || lbl.includes('legit') || lbl === 'label_0' || lbl === '0') {
        benign = Math.max(benign, score);
      }
    }
    const total = benign + phishing || 1;
    benign = Number((benign / total).toFixed(4));
    phishing = Number((phishing / total).toFixed(4));

    return {
      repoId: 'xynaxdev/ph5-image-resnet50',
      task: 'image-classification',
      label: phishing > benign ? 'phishing' : 'benign',
      probs: { benign, phishing },
      latencyMs: Math.max(1, Math.round(performance.now() - start)),
      runtime: 'hf-inference-router',
    };
  } catch {
    return null;
  }
}
