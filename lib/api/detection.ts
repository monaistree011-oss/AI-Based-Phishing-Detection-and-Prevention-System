import apiClient, { apiGet, apiPost } from '../api-client';
import {
  DetectionRequest,
  DetectionResult,
  MultimodalAnalyzeResult,
  MultimodalMode,
  MultimodalProviderId,
  MultimodalProviderInfo,
} from '../types/api';

/**
 * Detect phishing in email content
 */
export async function detectEmail(request: DetectionRequest): Promise<DetectionResult> {
  return apiPost<DetectionResult>('/api/v1/detect/email', request);
}

/**
 * Detect phishing in URL
 */
export async function detectURL(request: DetectionRequest): Promise<DetectionResult> {
  return apiPost<DetectionResult>('/api/v1/detect/url', request);
}

/**
 * Detect phishing in text content
 */
export async function detectText(request: DetectionRequest): Promise<DetectionResult> {
  return apiPost<DetectionResult>('/api/v1/detect/text', request);
}

/**
 * Fetch available server-configured AI providers and models
 */
export async function getMultimodalProviders(): Promise<MultimodalProviderInfo[]> {
  const data = await apiGet<{ providers: MultimodalProviderInfo[] }>('/api/v1/multimodal/providers');
  return data.providers || [];
}

export interface HuggingFaceModelStatusItem {
  repoId: string;
  url: string;
  task: string;
  runtime: 'onnx-local' | 'hf-inference-router';
  status: 'ready' | 'loading' | 'requires_hf_token' | 'error';
  error?: string;
}

export async function getHuggingFaceModelStatus(): Promise<{
  namespace: string;
  models: HuggingFaceModelStatusItem[];
}> {
  return apiGet('/api/v1/huggingface/status');
}

/**
 * Analyze suspicious messages, links, scripts, or screenshots using multimodal deep learning & AI reasoning
 */
export async function analyzeMultimodal(params: {
  mode: MultimodalMode;
  query: string;
  file?: File | null;
  provider?: MultimodalProviderId;
  model?: string;
}): Promise<MultimodalAnalyzeResult> {
  if (params.file) {
    const formData = new FormData();
    formData.append('mode', params.mode);
    formData.append('query', params.query || '');
    if (params.provider) formData.append('provider', params.provider);
    if (params.model) formData.append('model', params.model);
    formData.append('file', params.file);
    const response = await apiClient.post<MultimodalAnalyzeResult>('/api/v1/multimodal/analyze', formData, {
      timeout: 60000,
    });
    return response.data;
  }

  const response = await apiClient.post<MultimodalAnalyzeResult>(
    '/api/v1/multimodal/analyze',
    {
      mode: params.mode,
      query: params.query || '',
      provider: params.provider || 'gemini',
      model: params.model,
    },
    { timeout: 60000 }
  );
  return response.data;
}
