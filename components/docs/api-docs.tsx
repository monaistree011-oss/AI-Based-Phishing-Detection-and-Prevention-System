'use client';

import React, { useEffect, useMemo, useState } from 'react';
import Link from 'next/link';
import {
  BookOpen,
  Check,
  ChevronRight,
  Code2,
  Copy,
  Cpu,
  ExternalLink,
  Menu,
  Play,
  Server,
  Shield,
  Terminal,
  X,
} from 'lucide-react';
import { getMultimodalProviders } from '@/lib/api/detection';
import type { MultimodalProviderId, MultimodalProviderInfo } from '@/lib/types/api';

type CodeLang = 'curl' | 'python' | 'javascript';

interface ParamRow {
  name: string;
  type: string;
  required: boolean;
  description: string;
}

interface HeaderRow {
  name: string;
  value: string;
  description: string;
}

interface ErrorRow {
  code: number;
  title: string;
  description: string;
}

interface DocTopic {
  id: string;
  group: 'ai' | 'multimodal' | 'detection' | 'platform';
  title: string;
  shortTitle: string;
  method: 'AI' | 'POST' | 'GET';
  path: string;
  description: string;
  headers: HeaderRow[];
  params: ParamRow[];
  sampleResponse: Record<string, unknown>;
  liveTest?: {
    method: 'GET' | 'POST';
    url: string;
    body?: Record<string, unknown>;
  };
  buildSnippets: (
    baseUrl: string,
    origin: string,
    provider: MultimodalProviderId,
    model: string
  ) => Record<CodeLang, string>;
}

const FALLBACK_PROVIDERS: MultimodalProviderInfo[] = [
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
    envVarHint: 'HF_TOKEN (optional)',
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

const GROUP_LABELS: Array<{ id: DocTopic['group']; label: string }> = [
  { id: 'ai', label: 'AI Engine' },
  { id: 'multimodal', label: 'Multimodal AI' },
  { id: 'detection', label: 'ML Detection Engines' },
  { id: 'platform', label: 'Sandbox, IOCs & Health' },
];

const ERROR_REFERENCE: ErrorRow[] = [
  {
    code: 400,
    title: 'Bad Request',
    description: 'Missing required body field, unsupported mode/provider, or invalid URL format.',
  },
  {
    code: 404,
    title: 'Not Found',
    description: 'Requested sandbox analysis ID, threat feed ID, or resource does not exist.',
  },
  {
    code: 429,
    title: 'Rate Limit Exceeded',
    description: 'Upstream AI provider quota throttled requests; retry with exponential backoff.',
  },
  {
    code: 503,
    title: 'Provider Not Configured',
    description: 'Selected server-side AI provider secret (e.g. GROQ_API_KEY) is not set.',
  },
  {
    code: 504,
    title: 'Upstream Timeout',
    description: 'AI reasoning model exceeded the request timeout budget; retry or switch model.',
  },
];

const DOC_TOPICS: DocTopic[] = [
  {
    id: 'ai-routing',
    group: 'ai',
    title: 'Multi-Provider AI Routing',
    shortTitle: 'Multi-Provider AI',
    method: 'AI',
    path: '/multimodal/analyze',
    description:
      'Route multimodal phishing verification through Google Gemini, Groq, OpenRouter, OpenAI, or self-hosted Ollama using server-configured environment credentials. All inference fuses ML heuristics with LLM reasoning on the backend without exposing secrets to the browser.',
    headers: [
      { name: 'Content-Type', value: 'application/json', description: 'JSON request payload (or multipart/form-data for image uploads).' },
    ],
    params: [
      { name: 'provider', type: 'string', required: false, description: 'Target AI engine: gemini (default), huggingface, groq, openrouter, openai, or ollama.' },
      { name: 'model', type: 'string', required: false, description: 'Optional model override belonging to the selected provider.' },
      { name: 'mode', type: 'string', required: true, description: 'Analysis mode: text, sms, emails, urls, script, images, or chat.' },
      { name: 'query', type: 'string', required: true, description: 'Message, URL, code snippet, or natural-language security prompt.' },
    ],
    sampleResponse: {
      mode: 'url',
      label: 'phishing',
      phishing_score: 0.94,
      probs: { benign: 0.06, phishing: 0.94 },
      url: 'https://paypa1-security-verify.tk/signin',
      detectedBrand: 'PayPal',
      indicators: ['Lookalike homoglyph domain', 'High-risk free TLD (.tk)', 'Credential harvesting lure'],
      signals: { nlp: 0.78, url: 0.96, visual: 0.12, ai: 0.95, ensemble: 0.94 },
      explanation: 'The domain impersonates PayPal using digit substitution (paypa1) on an untrusted .tk TLD.',
      latency_ms: 418,
      provider: 'gemini',
      model: 'gemini-4-hydrogen',
    },
    liveTest: {
      method: 'GET',
      url: '/api/v1/multimodal/providers',
    },
    buildSnippets: (baseUrl, _origin, provider, model) => ({
      curl: `curl -X POST "${baseUrl}/multimodal/analyze" \\
  -H "Content-Type: application/json" \\
  -d '{
    "mode": "urls",
    "query": "https://paypa1-security-verify.tk/signin",
    "provider": "${provider}",
    "model": "${model}"
  }'`,
      python: `import requests

res = requests.post(
    "${baseUrl}/multimodal/analyze",
    json={
        "mode": "urls",
        "query": "https://paypa1-security-verify.tk/signin",
        "provider": "${provider}",
        "model": "${model}",
    },
    timeout=30,
)
print(res.json())`,
      javascript: `const res = await fetch("${baseUrl}/multimodal/analyze", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({
    mode: "urls",
    query: "https://paypa1-security-verify.tk/signin",
    provider: "${provider}",
    model: "${model}",
  }),
});
const data = await res.json();
console.log(data);`,
    }),
  },
  {
    id: 'multimodal-url',
    group: 'multimodal',
    title: 'Multimodal URL & Domain Verification',
    shortTitle: 'URL Verification',
    method: 'POST',
    path: '/multimodal/analyze',
    description:
      'Analyze suspicious links, punycode/homoglyph domains, shortened URLs, and official brand ecosystems using combined URL GNN heuristics, allowlist calibration, and AI reasoning.',
    headers: [
      { name: 'Content-Type', value: 'application/json', description: 'JSON payload containing mode="urls" and target URL in query.' },
    ],
    params: [
      { name: 'mode', type: '"urls"', required: true, description: 'Routes request to URL GNN + brand impersonation + AI verification.' },
      { name: 'query', type: 'string', required: true, description: 'Full HTTP/HTTPS URL or domain string to inspect.' },
      { name: 'provider', type: 'string', required: false, description: 'Optional provider ID (gemini, groq, openrouter, openai, ollama).' },
      { name: 'model', type: 'string', required: false, description: 'Optional model identifier for the chosen provider.' },
    ],
    sampleResponse: {
      mode: 'url',
      label: 'benign',
      phishing_score: 0.03,
      probs: { benign: 0.97, phishing: 0.03 },
      url: 'https://accounts.google.com/signin',
      detectedBrand: 'Google',
      indicators: ['Verified official domain ecosystem', 'Valid HTTPS scheme', 'Zero homoglyph mismatch'],
      signals: { nlp: 0.02, url: 0.03, visual: 0.0, ai: 0.04, ensemble: 0.03 },
      explanation: 'Domain belongs to an official verified ecosystem with no credential spoofing indicators.',
      latency_ms: 285,
      provider: 'gemini',
      model: 'gemini-4-hydrogen',
    },
    liveTest: {
      method: 'POST',
      url: '/api/v1/multimodal/analyze',
      body: { mode: 'urls', query: 'https://paypa1-security-verify.tk/signin' },
    },
    buildSnippets: (baseUrl, _origin, provider, model) => ({
      curl: `curl -X POST "${baseUrl}/multimodal/analyze" \\
  -H "Content-Type: application/json" \\
  -d '{
    "mode": "urls",
    "query": "https://micros0ft-login-support.com/auth",
    "provider": "${provider}",
    "model": "${model}"
  }'`,
      python: `import requests

res = requests.post(
    "${baseUrl}/multimodal/analyze",
    json={
        "mode": "urls",
        "query": "https://micros0ft-login-support.com/auth",
        "provider": "${provider}",
        "model": "${model}",
    },
    timeout=30,
)
print(res.json())`,
      javascript: `const res = await fetch("${baseUrl}/multimodal/analyze", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({
    mode: "urls",
    query: "https://micros0ft-login-support.com/auth",
    provider: "${provider}",
    model: "${model}",
  }),
});
console.log(await res.json());`,
    }),
  },
  {
    id: 'multimodal-messages',
    group: 'multimodal',
    title: 'Text, SMS, Emails & Script Analysis',
    shortTitle: 'Text, SMS, Email & Script',
    method: 'POST',
    path: '/multimodal/analyze',
    description:
      'Inspect email bodies, SMS/smishing messages, raw text lures, or suspicious JavaScript/PowerShell/HTML scripts. Separates legitimate transactional OTP alerts and benign auth code from malicious lures.',
    headers: [
      { name: 'Content-Type', value: 'application/json', description: 'Standard JSON payload.' },
    ],
    params: [
      { name: 'mode', type: '"text" | "sms" | "emails" | "script"', required: true, description: 'Selects specialized NLP, smishing, email, or AST script detectors.' },
      { name: 'query', type: 'string', required: true, description: 'Message body, email text, SMS content, or source code to analyze.' },
      { name: 'provider', type: 'string', required: false, description: 'AI provider used for semantic reasoning.' },
      { name: 'model', type: 'string', required: false, description: 'Specific model ID for the selected provider.' },
    ],
    sampleResponse: {
      mode: 'sms',
      label: 'benign',
      phishing_score: 0.04,
      probs: { benign: 0.96, phishing: 0.04 },
      indicators: ['Standard one-time verification code format', 'No external credential link'],
      signals: { nlp: 0.05, url: 0.0, visual: 0.0, ai: 0.03, ensemble: 0.04 },
      explanation: 'Standard 6-digit authentication OTP notification without deceptive call-to-action links.',
      latency_ms: 312,
      provider: 'gemini',
      model: 'gemini-4-hydrogen',
    },
    liveTest: {
      method: 'POST',
      url: '/api/v1/multimodal/analyze',
      body: {
        mode: 'sms',
        query: 'Your bank verification code is 482910. Never share this OTP with anyone.',
      },
    },
    buildSnippets: (baseUrl, _origin, provider, model) => ({
      curl: `curl -X POST "${baseUrl}/multimodal/analyze" \\
  -H "Content-Type: application/json" \\
  -d '{
    "mode": "emails",
    "query": "URGENT: Your payroll account is suspended. Confirm password within 2 hours at http://hr-payroll-update.xyz",
    "provider": "${provider}",
    "model": "${model}"
  }'`,
      python: `import requests

res = requests.post(
    "${baseUrl}/multimodal/analyze",
    json={
        "mode": "emails",
        "query": "URGENT: Your payroll account is suspended. Confirm password within 2 hours at http://hr-payroll-update.xyz",
        "provider": "${provider}",
        "model": "${model}",
    },
    timeout=30,
)
print(res.json())`,
      javascript: `const res = await fetch("${baseUrl}/multimodal/analyze", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({
    mode: "emails",
    query: "URGENT: Your payroll account is suspended. Confirm password within 2 hours at http://hr-payroll-update.xyz",
    provider: "${provider}",
    model: "${model}",
  }),
});
console.log(await res.json());`,
    }),
  },
  {
    id: 'multimodal-images',
    group: 'multimodal',
    title: 'Screenshot & Image Vision + OCR',
    shortTitle: 'Image & Vision OCR',
    method: 'POST',
    path: '/multimodal/analyze',
    description:
      'Upload suspicious login page screenshots, QR phishing captures, or spoofed email images via multipart/form-data. Extracts embedded OCR text, identifies brand impersonation, and evaluates visual deception.',
    headers: [
      { name: 'Content-Type', value: 'multipart/form-data', description: 'Send file binary along with form fields mode="images", query, provider, model.' },
    ],
    params: [
      { name: 'mode', type: '"images"', required: true, description: 'Enables multimodal vision reasoning and OCR text extraction.' },
      { name: 'file', type: 'File (PNG/JPG/WEBP)', required: true, description: 'Uploaded screenshot image (up to 100 MB).' },
      { name: 'query', type: 'string', required: false, description: 'Optional context or suspected URL associated with the screenshot.' },
      { name: 'provider', type: 'string', required: false, description: 'Vision-capable AI provider.' },
    ],
    sampleResponse: {
      mode: 'image',
      label: 'phishing',
      phishing_score: 0.91,
      probs: { benign: 0.09, phishing: 0.91 },
      ocr: 'Sign in to Microsoft 365 · Verify your session immediately to avoid lockout',
      detectedBrand: 'Microsoft',
      indicators: ['Spoofed Microsoft login branding', 'Urgency banner in screenshot', 'Mismatching form origin'],
      signals: { nlp: 0.84, url: 0.75, visual: 0.93, ai: 0.92, ensemble: 0.91 },
      explanation: 'Screenshot replicates Microsoft 365 sign-in layout with urgency pressure text.',
      latency_ms: 840,
      provider: 'gemini',
      model: 'gemini-4-hydrogen',
    },
    buildSnippets: (baseUrl, _origin, provider, model) => ({
      curl: `curl -X POST "${baseUrl}/multimodal/analyze" \\
  -F "mode=images" \\
  -F "query=Check this login screenshot for brand spoofing" \\
  -F "provider=${provider}" \\
  -F "model=${model}" \\
  -F "file=@./suspicious-login.png"`,
      python: `import requests

with open("suspicious-login.png", "rb") as img:
    res = requests.post(
        "${baseUrl}/multimodal/analyze",
        data={
            "mode": "images",
            "query": "Check this login screenshot for brand spoofing",
            "provider": "${provider}",
            "model": "${model}",
        },
        files={"file": img},
        timeout=45,
    )
print(res.json())`,
      javascript: `const form = new FormData();
form.append("mode", "images");
form.append("query", "Check this login screenshot for brand spoofing");
form.append("provider", "${provider}");
form.append("model", "${model}");
form.append("file", fileInput.files[0]);

const res = await fetch("${baseUrl}/multimodal/analyze", {
  method: "POST",
  body: form,
});
console.log(await res.json());`,
    }),
  },
  {
    id: 'multimodal-chat',
    group: 'multimodal',
    title: 'Conversational Chat & Auto-Intent',
    shortTitle: 'Chat Intent Router',
    method: 'POST',
    path: '/multimodal/analyze',
    description:
      'Auto-detect user intent from free-form prompts. Evaluates whether the message contains a URL, script, screenshot, or security question and runs the matching threat classifier or advisor reply.',
    headers: [
      { name: 'Content-Type', value: 'application/json', description: 'JSON payload with mode="chat".' },
    ],
    params: [
      { name: 'mode', type: '"chat"', required: true, description: 'Activates intent classification (chat, url_check, script_check, text_message).' },
      { name: 'query', type: 'string', required: true, description: 'Natural language question or pasted artifact to triage.' },
      { name: 'provider', type: 'string', required: false, description: 'AI provider engine ID.' },
    ],
    sampleResponse: {
      mode: 'chat',
      intent: 'url_check',
      label: 'phishing',
      phishing_score: 0.89,
      probs: { benign: 0.11, phishing: 0.89 },
      url: 'https://dhl-parcel-fee-pay.top/track',
      indicators: ['Unrecognized delivery domain on .top TLD', 'Payment fee lure'],
      explanation: 'Detected URL inside chat prompt. The domain mimics DHL parcel tracking to collect card fees.',
      reply: 'Do not open https://dhl-parcel-fee-pay.top/track — it shows classic parcel-fee phishing traits.',
      latency_ms: 460,
      provider: 'gemini',
      model: 'gemini-4-hydrogen',
    },
    liveTest: {
      method: 'POST',
      url: '/api/v1/multimodal/analyze',
      body: { mode: 'chat', query: 'Is https://dhl-parcel-fee-pay.top/track safe to open?' },
    },
    buildSnippets: (baseUrl, _origin, provider, model) => ({
      curl: `curl -X POST "${baseUrl}/multimodal/analyze" \\
  -H "Content-Type: application/json" \\
  -d '{
    "mode": "chat",
    "query": "Can you check if https://dhl-parcel-fee-pay.top/track is safe?",
    "provider": "${provider}",
    "model": "${model}"
  }'`,
      python: `import requests

res = requests.post(
    "${baseUrl}/multimodal/analyze",
    json={
        "mode": "chat",
        "query": "Can you check if https://dhl-parcel-fee-pay.top/track is safe?",
        "provider": "${provider}",
        "model": "${model}",
    },
    timeout=30,
)
print(res.json())`,
      javascript: `const res = await fetch("${baseUrl}/multimodal/analyze", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({
    mode: "chat",
    query: "Can you check if https://dhl-parcel-fee-pay.top/track is safe?",
    provider: "${provider}",
    model: "${model}",
  }),
});
console.log(await res.json());`,
    }),
  },
  {
    id: 'multimodal-providers',
    group: 'multimodal',
    title: 'Discover Configured AI Providers',
    shortTitle: 'List AI Providers',
    method: 'GET',
    path: '/multimodal/providers',
    description:
      'Returns all supported multimodal AI providers, supported model lists, image capabilities, and whether each provider secret is configured on the server.',
    headers: [],
    params: [],
    sampleResponse: {
      providers: [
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
          id: 'groq',
          name: 'Groq',
          badge: 'Free tier',
          configured: false,
          defaultModel: 'qwen/qwen3-32b',
          models: ['qwen/qwen3-32b', 'llama-3.3-70b-versatile'],
          supportsImages: true,
          envVarHint: 'GROQ_API_KEY',
        },
      ],
    },
    liveTest: {
      method: 'GET',
      url: '/api/v1/multimodal/providers',
    },
    buildSnippets: (baseUrl) => ({
      curl: `curl "${baseUrl}/multimodal/providers"`,
      python: `import requests

res = requests.get("${baseUrl}/multimodal/providers", timeout=10)
print(res.json())`,
      javascript: `const res = await fetch("${baseUrl}/multimodal/providers");
console.log(await res.json());`,
    }),
  },
  {
    id: 'huggingface-status',
    group: 'ai',
    title: 'Hugging Face (xynaxdev/ph5) Model Status',
    shortTitle: 'xynaxdev HF Models',
    method: 'GET',
    path: '/huggingface/status',
    description:
      'Inspect live readiness of the integrated Hugging Face xynaxdev models (ph5-url-distilbert, ph5-text-bert running via local quantized ONNX runtime, and optional ph5-image-resnet50 via HF Inference Router).',
    headers: [],
    params: [],
    sampleResponse: {
      namespace: 'https://huggingface.co/xynaxdev',
      models: [
        {
          repoId: 'xynaxdev/ph5-url-distilbert',
          url: 'https://huggingface.co/xynaxdev/ph5-url-distilbert',
          runtime: 'onnx-local',
          status: 'ready',
        },
        {
          repoId: 'xynaxdev/ph5-text-bert',
          url: 'https://huggingface.co/xynaxdev/ph5-text-bert',
          runtime: 'onnx-local',
          status: 'ready',
        },
        {
          repoId: 'xynaxdev/ph5-image-resnet50',
          url: 'https://huggingface.co/xynaxdev/ph5-image-resnet50',
          runtime: 'hf-inference-router',
          status: 'requires_hf_token',
        },
      ],
    },
    liveTest: {
      method: 'GET',
      url: '/api/v1/huggingface/status',
    },
    buildSnippets: (baseUrl) => ({
      curl: `curl "${baseUrl}/huggingface/status"`,
      python: `import requests

res = requests.get("${baseUrl}/huggingface/status", timeout=10)
print(res.json())`,
      javascript: `const res = await fetch("${baseUrl}/huggingface/status");
console.log(await res.json());`,
    }),
  },
  {
    id: 'detect-url',
    group: 'detection',
    title: 'Fast Heuristic URL Classifier',
    shortTitle: 'POST /detect/url',
    method: 'POST',
    path: '/detect/url',
    description:
      'Sub-10ms deterministic URL analysis scoring lexical entropy, brand lookalikes, punycode, suspicious TLDs, and IP-literal hosts while allowlisting verified official ecosystems.',
    headers: [
      { name: 'Content-Type', value: 'application/json', description: 'JSON request body.' },
    ],
    params: [
      { name: 'url', type: 'string (URL)', required: true, description: 'Valid HTTP/HTTPS URL string.' },
      { name: 'legitimateDomain', type: 'string', required: false, description: 'Optional expected legitimate domain for strict brand comparison.' },
      { name: 'organizationId', type: 'string', required: false, description: 'Optional tenant identifier for telemetry events.' },
    ],
    sampleResponse: {
      isThreat: true,
      confidence: 0.93,
      threatType: 'phishing',
      severity: 'critical',
      indicators: ['Suspicious TLD (.tk)', 'Brand typosquatting pattern (paypal)', 'Login path keyword'],
      recommendation: 'Block URL immediately and quarantine associated message.',
      metadata: {
        processingTimeMs: 4,
        timestamp: '2026-12-02T10:00:00.000Z',
        modelVersion: 'url-gnn-v2.4',
      },
    },
    liveTest: {
      method: 'POST',
      url: '/api/v1/detect/url',
      body: { url: 'https://paypa1-security-verify.tk/signin' },
    },
    buildSnippets: (baseUrl) => ({
      curl: `curl -X POST "${baseUrl}/detect/url" \\
  -H "Content-Type: application/json" \\
  -d '{"url": "https://paypa1-security-verify.tk/signin"}'`,
      python: `import requests

res = requests.post(
    "${baseUrl}/detect/url",
    json={"url": "https://paypa1-security-verify.tk/signin"},
    timeout=10,
)
print(res.json())`,
      javascript: `const res = await fetch("${baseUrl}/detect/url", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ url: "https://paypa1-security-verify.tk/signin" }),
});
console.log(await res.json());`,
    }),
  },
  {
    id: 'detect-email',
    group: 'detection',
    title: 'Email, Text & SMS ML Detectors',
    shortTitle: 'POST /detect/email · sms · text',
    method: 'POST',
    path: '/detect/email',
    description:
      'Dedicated low-latency NLP & structural threat detection endpoints for emails (/detect/email), SMS smishing (/detect/sms), and raw text (/detect/text) with zero-false-positive OTP awareness.',
    headers: [
      { name: 'Content-Type', value: 'application/json', description: 'JSON request body.' },
    ],
    params: [
      { name: 'emailContent', type: 'string', required: true, description: 'For /detect/email: full subject and body text.' },
      { name: 'message / sender', type: 'string', required: false, description: 'For /detect/sms: message text (required) and optional sender string.' },
      { name: 'text', type: 'string', required: false, description: 'For /detect/text: arbitrary text snippet.' },
    ],
    sampleResponse: {
      isThreat: true,
      confidence: 0.88,
      threatType: 'credential_harvesting',
      severity: 'high',
      indicators: ['Urgency coercion language', 'External credential verification link'],
      recommendation: 'Quarantine email and alert security operations.',
      metadata: {
        processingTimeMs: 6,
        timestamp: '2026-12-02T10:00:00.000Z',
        modelVersion: 'roberta-nlp-v3.1',
      },
    },
    liveTest: {
      method: 'POST',
      url: '/api/v1/detect/email',
      body: {
        emailContent: 'URGENT: Verify your corporate SSO password now at http://sso-corp-verify.xyz/login',
      },
    },
    buildSnippets: (baseUrl) => ({
      curl: `curl -X POST "${baseUrl}/detect/email" \\
  -H "Content-Type: application/json" \\
  -d '{"emailContent": "URGENT: Verify your corporate SSO password now at http://sso-corp-verify.xyz/login"}'`,
      python: `import requests

res = requests.post(
    "${baseUrl}/detect/email",
    json={"emailContent": "URGENT: Verify your corporate SSO password now at http://sso-corp-verify.xyz/login"},
    timeout=10,
)
print(res.json())`,
      javascript: `const res = await fetch("${baseUrl}/detect/email", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({
    emailContent: "URGENT: Verify your corporate SSO password now at http://sso-corp-verify.xyz/login",
  }),
});
console.log(await res.json());`,
    }),
  },
  {
    id: 'sandbox-ioc',
    group: 'platform',
    title: 'Sandbox Submission & IOC Lookup',
    shortTitle: 'Sandbox & IOC Check',
    method: 'POST',
    path: '/sandbox/analyze/url',
    description:
      'Submit a suspicious URL or file to the dynamic behavioral sandbox (returns HTTP 202 with analysis_id for polling GET /sandbox/analysis/:id) or query threat reputation via POST /ioc/check.',
    headers: [
      { name: 'Content-Type', value: 'application/json', description: 'JSON payload for URL sandbox or IOC check.' },
    ],
    params: [
      { name: 'url', type: 'string (URL)', required: true, description: 'Target URL to execute inside behavioral sandbox (/sandbox/analyze/url).' },
      { name: 'iocType', type: 'enum', required: false, description: 'For /ioc/check: url, domain, ip, hash_md5, hash_sha1, hash_sha256, filename, email.' },
      { name: 'iocValue', type: 'string', required: false, description: 'For /ioc/check: value to look up against threat intelligence stores.' },
    ],
    sampleResponse: {
      analysis_id: 'sbx-7d2a9f10-4b3c-4e8a-912c-8a19d0f21c10',
      status: 'pending',
      message: 'URL submitted for sandbox analysis',
    },
    liveTest: {
      method: 'POST',
      url: '/api/v1/ioc/check',
      body: { iocType: 'domain', iocValue: 'paypa1-security-verify.tk' },
    },
    buildSnippets: (baseUrl) => ({
      curl: `# 1) Submit URL to Behavioral Sandbox
curl -X POST "${baseUrl}/sandbox/analyze/url" \\
  -H "Content-Type: application/json" \\
  -d '{"url": "https://paypa1-security-verify.tk/signin"}'

# 2) Check IOC Reputation
curl -X POST "${baseUrl}/ioc/check" \\
  -H "Content-Type: application/json" \\
  -d '{"iocType": "domain", "iocValue": "paypa1-security-verify.tk"}'`,
      python: `import requests

# Submit to Sandbox
sbx = requests.post(
    "${baseUrl}/sandbox/analyze/url",
    json={"url": "https://paypa1-security-verify.tk/signin"},
    timeout=10,
).json()
print("Sandbox ID:", sbx["analysis_id"])

# Check IOC reputation
ioc = requests.post(
    "${baseUrl}/ioc/check",
    json={"iocType": "domain", "iocValue": "paypa1-security-verify.tk"},
    timeout=10,
).json()
print("IOC Match:", ioc)`,
      javascript: `const sbx = await fetch("${baseUrl}/sandbox/analyze/url", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ url: "https://paypa1-security-verify.tk/signin" }),
}).then((r) => r.json());

const ioc = await fetch("${baseUrl}/ioc/check", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ iocType: "domain", iocValue: "paypa1-security-verify.tk" }),
}).then((r) => r.json());

console.log({ sbx, ioc });`,
    }),
  },
  {
    id: 'health-stats',
    group: 'platform',
    title: 'Telemetry Stats & Service Health',
    shortTitle: 'GET /dashboard/stats · /health',
    method: 'GET',
    path: '/dashboard/stats',
    description:
      'Retrieve real-time platform detection metrics, blocked threat totals, and active engine latency via GET /api/v1/dashboard/stats or verify liveness via GET /health.',
    headers: [],
    params: [],
    sampleResponse: {
      totalScans: 14820,
      threatsBlocked: 1942,
      activeFeeds: 5,
      accuracyRate: 99.2,
      avgLatencyMs: 14,
      recentActivity: [],
    },
    liveTest: {
      method: 'GET',
      url: '/api/v1/dashboard/stats',
    },
    buildSnippets: (baseUrl, origin) => ({
      curl: `curl "${origin}/health"
curl "${baseUrl}/dashboard/stats"`,
      python: `import requests

health = requests.get("${origin}/health", timeout=10).json()
stats = requests.get("${baseUrl}/dashboard/stats", timeout=10).json()
print(health, stats)`,
      javascript: `const [health, stats] = await Promise.all([
  fetch("${origin}/health").then((r) => r.json()),
  fetch("${baseUrl}/dashboard/stats").then((r) => r.json()),
]);
console.log({ health, stats });`,
    }),
  },
];

function MethodBadge({ method }: { method: DocTopic['method'] }) {
  const styles =
    method === 'POST'
      ? 'bg-emerald-50 text-emerald-700 border-emerald-200 dark:bg-emerald-950/50 dark:text-emerald-300 dark:border-emerald-800'
      : method === 'GET'
        ? 'bg-sky-50 text-sky-700 border-sky-200 dark:bg-sky-950/50 dark:text-sky-300 dark:border-sky-800'
        : 'bg-orange-50 text-[#E83C00] border-orange-200 dark:bg-orange-950/40 dark:text-orange-300 dark:border-orange-800';

  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 text-[11px] font-mono font-semibold uppercase tracking-wide rounded border whitespace-nowrap shrink-0 ${styles}`}
    >
      {method}
    </span>
  );
}

export function ApiDocs() {
  const [activeTopicId, setActiveTopicId] = useState<string>('ai-routing');
  const [codeLang, setCodeLang] = useState<CodeLang>('curl');
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const [providers, setProviders] = useState<MultimodalProviderInfo[]>(FALLBACK_PROVIDERS);
  const [selectedProvider, setSelectedProvider] = useState<MultimodalProviderId>('gemini');
  const [selectedModel, setSelectedModel] = useState<string>('gemini-4-hydrogen');

  const [liveLoading, setLiveLoading] = useState(false);
  const [liveResponse, setLiveResponse] = useState<string | null>(null);
  const [liveStatus, setLiveStatus] = useState<number | null>(null);

  const origin = typeof window !== 'undefined' ? window.location.origin : 'http://localhost:3000';
  const baseUrl = `${origin}/api/v1`;

  useEffect(() => {
    getMultimodalProviders()
      .then((list) => {
        if (list.length > 0) {
          setProviders(list);
          const preferred = list.find((p) => p.id === 'gemini' && p.configured) || list.find((p) => p.configured);
          if (preferred) {
            setSelectedProvider(preferred.id);
            setSelectedModel(preferred.defaultModel);
          }
        }
      })
      .catch(() => {
        // Fallback metadata remains available if offline
      });
  }, []);

  const activeTopic = useMemo(
    () => DOC_TOPICS.find((t) => t.id === activeTopicId) || DOC_TOPICS[0],
    [activeTopicId]
  );

  const activeProviderMeta = useMemo(
    () => providers.find((p) => p.id === selectedProvider) || providers[0],
    [providers, selectedProvider]
  );

  const snippets = useMemo(
    () => activeTopic.buildSnippets(baseUrl, origin, selectedProvider, selectedModel),
    [activeTopic, baseUrl, origin, selectedProvider, selectedModel]
  );

  useEffect(() => {
    setLiveResponse(null);
    setLiveStatus(null);
  }, [activeTopicId]);

  const copyText = async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey((prev) => (prev === key ? null : prev)), 1800);
    } catch {
      // Clipboard blocked in non-HTTPS context; ignore cleanly
    }
  };

  const handleSelectProvider = (providerId: MultimodalProviderId) => {
    setSelectedProvider(providerId);
    const meta = providers.find((p) => p.id === providerId);
    if (meta) {
      setSelectedModel(meta.defaultModel);
    }
  };

  const runLiveTest = async () => {
    if (!activeTopic.liveTest || liveLoading) return;
    setLiveLoading(true);
    setLiveResponse(null);
    setLiveStatus(null);
    try {
      const payloadBody =
        activeTopic.liveTest.url === '/api/v1/multimodal/analyze' && activeTopic.liveTest.body
          ? {
              ...activeTopic.liveTest.body,
              provider: selectedProvider,
              model: selectedModel,
            }
          : activeTopic.liveTest.body;

      const res = await fetch(activeTopic.liveTest.url, {
        method: activeTopic.liveTest.method,
        headers: payloadBody ? { 'Content-Type': 'application/json' } : undefined,
        body: payloadBody ? JSON.stringify(payloadBody) : undefined,
      });
      setLiveStatus(res.status);
      const data = await res.json();
      setLiveResponse(JSON.stringify(data, null, 2));
    } catch (err: any) {
      setLiveStatus(500);
      setLiveResponse(JSON.stringify({ error: err?.message || 'Request failed' }, null, 2));
    } finally {
      setLiveLoading(false);
    }
  };

  const renderSidebarLinks = (closeOnPick = false) => (
    <div className="space-y-6">
      {GROUP_LABELS.map((group) => {
        const items = DOC_TOPICS.filter((t) => t.group === group.id);
        return (
          <div key={group.id}>
            <div className="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground px-3 mb-2">
              {group.label}
            </div>
            <div className="space-y-1">
              {items.map((topic) => {
                const isSelected = topic.id === activeTopic.id;
                return (
                  <button
                    key={topic.id}
                    type="button"
                    onClick={() => {
                      setActiveTopicId(topic.id);
                      if (closeOnPick) setMobileNavOpen(false);
                    }}
                    className={`w-full flex items-center justify-between gap-2 px-3 py-2 text-left text-sm rounded-lg transition-colors ${
                      isSelected
                        ? 'bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-900 font-medium'
                        : 'text-muted-foreground hover:text-foreground hover:bg-muted'
                    }`}
                  >
                    <span className="truncate">{topic.shortTitle}</span>
                    <span
                      className={`text-[10px] font-mono font-semibold shrink-0 ${
                        isSelected
                          ? 'text-orange-300 dark:text-[#E83C00]'
                          : topic.method === 'POST'
                            ? 'text-emerald-600 dark:text-emerald-400'
                            : topic.method === 'GET'
                              ? 'text-sky-600 dark:text-sky-400'
                              : 'text-[#E83C00]'
                      }`}
                    >
                      {topic.method}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>
        );
      })}
    </div>
  );

  return (
    <div className="p-6 max-w-7xl mx-auto space-y-6">
      {/* Header Banner */}
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 pb-6 border-b border-border">
        <div className="space-y-2">
          <div className="flex items-center gap-2 text-xs text-muted-foreground">
            <BookOpen className="w-4 h-4 text-[#E83C00]" />
            <span>Developer Documentation</span>
            <span aria-hidden="true">·</span>
            <span>REST API v1</span>
            <span aria-hidden="true">·</span>
            <span>Multimodal AI & ML Engine</span>
          </div>
          <h1 className="text-3xl font-bold text-foreground tracking-tight">
            API Reference & Multimodal Docs
          </h1>
          <p className="text-sm text-muted-foreground max-w-2xl">
            Integrate real-time phishing detection, URL GNN verification, vision OCR, and multi-provider AI reasoning into your workflows.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3 shrink-0">
          <div className="flex items-center gap-2 px-3 py-2 rounded-lg border border-border bg-card text-xs">
            <span className="text-muted-foreground font-medium whitespace-nowrap">Base URL</span>
            <code className="font-mono text-foreground">{baseUrl}</code>
            <button
              type="button"
              onClick={() => copyText('base-url', baseUrl)}
              className="p-1 rounded hover:bg-muted text-muted-foreground hover:text-foreground transition-colors"
              aria-label="Copy base URL"
            >
              {copiedKey === 'base-url' ? (
                <Check className="w-3.5 h-3.5 text-emerald-600" />
              ) : (
                <Copy className="w-3.5 h-3.5" />
              )}
            </button>
          </div>

          <Link
            href="/detection"
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-[#E83C00] text-white text-xs font-medium hover:bg-[#d13600] transition-colors whitespace-nowrap shrink-0"
          >
            <Shield className="w-3.5 h-3.5" />
            <span>Open Analyzer</span>
            <ExternalLink className="w-3 h-3" />
          </Link>
        </div>
      </div>

      {/* Mobile Topic Drawer Trigger */}
      <div className="lg:hidden">
        <button
          type="button"
          onClick={() => setMobileNavOpen((prev) => !prev)}
          className="w-full flex items-center justify-between px-4 py-2.5 rounded-lg border border-border bg-card text-sm font-medium text-foreground"
        >
          <span className="flex items-center gap-2">
            <Menu className="w-4 h-4 text-muted-foreground" />
            <span>All Topics · {activeTopic.shortTitle}</span>
          </span>
          {mobileNavOpen ? <X className="w-4 h-4" /> : <ChevronRight className="w-4 h-4" />}
        </button>
        {mobileNavOpen && (
          <div className="mt-2 p-4 rounded-xl border border-border bg-card">
            {renderSidebarLinks(true)}
          </div>
        )}
      </div>

      {/* Main Split Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
        {/* Sticky Desktop Sidebar */}
        <aside className="hidden lg:block lg:col-span-3 sticky top-6 p-4 rounded-xl border border-border bg-card">
          {renderSidebarLinks(false)}
        </aside>

        {/* Active Topic Documentation Panel */}
        <main className="lg:col-span-9 space-y-6">
          <section className="p-6 rounded-xl border border-border bg-card space-y-6">
            {/* Topic Title & Endpoint Path */}
            <div className="space-y-3 pb-5 border-b border-border">
              <div className="flex flex-wrap items-center gap-2.5">
                <MethodBadge method={activeTopic.method} />
                <code className="text-xs font-mono px-2.5 py-1 rounded bg-muted text-foreground">
                  {activeTopic.id === 'health-stats' ? '/health · /api/v1/dashboard/stats' : `/api/v1${activeTopic.path}`}
                </code>
              </div>
              <h2 className="text-2xl font-semibold text-foreground tracking-tight">
                {activeTopic.title}
              </h2>
              <p className="text-sm text-muted-foreground leading-relaxed">
                {activeTopic.description}
              </p>
            </div>

            {/* Interactive Multi-Provider AI Selector (no personal key inputs) */}
            {(activeTopic.id === 'ai-routing' || activeTopic.group === 'multimodal') && (
              <div className="space-y-4 pb-5 border-b border-border">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Cpu className="w-4 h-4 text-[#E83C00]" />
                    <h3 className="text-sm font-semibold text-foreground">
                      Snippet AI Provider & Model
                    </h3>
                  </div>
                  <span className="text-xs text-muted-foreground">
                    Configured via server Secrets ({activeProviderMeta?.envVarHint})
                  </span>
                </div>

                <div className="grid grid-cols-2 sm:grid-cols-5 gap-2">
                  {providers.map((p) => {
                    const active = p.id === selectedProvider;
                    return (
                      <button
                        key={p.id}
                        type="button"
                        onClick={() => handleSelectProvider(p.id)}
                        className={`p-2.5 rounded-lg border text-left transition-colors ${
                          active
                            ? 'border-[#E83C00] bg-orange-50/70 dark:bg-orange-950/30'
                            : 'border-border bg-background hover:bg-muted/60'
                        }`}
                      >
                        <div className="text-xs font-semibold text-foreground truncate">{p.name}</div>
                        <div className="flex items-center gap-1.5 mt-1 text-[11px] text-muted-foreground">
                          <span className="truncate">{p.badge}</span>
                          <span aria-hidden="true">·</span>
                          <span className={p.configured ? 'text-emerald-600 dark:text-emerald-400 font-medium' : ''}>
                            {p.configured ? 'Active' : 'Env'}
                          </span>
                        </div>
                      </button>
                    );
                  })}
                </div>

                {activeProviderMeta && (
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-xs text-muted-foreground mr-1">Model:</span>
                    {activeProviderMeta.models.map((m) => (
                      <button
                        key={m}
                        type="button"
                        onClick={() => setSelectedModel(m)}
                        className={`px-2.5 py-1 rounded-md text-xs font-mono transition-colors ${
                          selectedModel === m
                            ? 'bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-900'
                            : 'bg-muted text-muted-foreground hover:text-foreground'
                        }`}
                      >
                        {m}
                      </button>
                    ))}
                  </div>
                )}

                {activeTopic.id === 'ai-routing' && (
                  <div className="overflow-x-auto">
                    <table className="w-full text-left border-collapse text-xs">
                      <thead>
                        <tr className="border-b border-border text-muted-foreground">
                          <th className="py-2 pr-4 font-medium">Provider</th>
                          <th className="py-2 pr-4 font-medium">Server Secret</th>
                          <th className="py-2 pr-4 font-medium">Default Model</th>
                          <th className="py-2 pr-4 font-medium">Vision OCR</th>
                          <th className="py-2 font-medium text-right">Status</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-border">
                        {providers.map((p) => (
                          <tr key={p.id} className="hover:bg-muted/40">
                            <td className="py-2.5 pr-4 font-medium text-foreground">{p.name}</td>
                            <td className="py-2.5 pr-4 font-mono text-muted-foreground">{p.envVarHint}</td>
                            <td className="py-2.5 pr-4 font-mono text-foreground">{p.defaultModel}</td>
                            <td className="py-2.5 pr-4 text-muted-foreground">
                              {p.supportsImages ? 'Supported' : 'Text only'}
                            </td>
                            <td className="py-2.5 text-right font-medium">
                              <span
                                className={
                                  p.configured
                                    ? 'text-emerald-600 dark:text-emerald-400'
                                    : 'text-muted-foreground'
                                }
                              >
                                {p.configured ? 'Configured' : 'Not configured'}
                              </span>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            )}

            {/* Headers */}
            {activeTopic.headers.length > 0 && (
              <div className="space-y-3">
                <h3 className="text-sm font-semibold text-foreground">Request Headers</h3>
                <div className="overflow-x-auto border border-border rounded-lg">
                  <table className="w-full text-left border-collapse text-xs">
                    <thead>
                      <tr className="border-b border-border bg-muted/40 text-muted-foreground">
                        <th className="py-2.5 px-3 font-medium">Header</th>
                        <th className="py-2.5 px-3 font-medium">Value</th>
                        <th className="py-2.5 px-3 font-medium">Description</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-border">
                      {activeTopic.headers.map((h) => (
                        <tr key={h.name}>
                          <td className="py-2.5 px-3 font-mono font-medium text-foreground">{h.name}</td>
                          <td className="py-2.5 px-3 font-mono text-muted-foreground">{h.value}</td>
                          <td className="py-2.5 px-3 text-muted-foreground">{h.description}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}

            {/* Request Parameters */}
            {activeTopic.params.length > 0 && (
              <div className="space-y-3">
                <h3 className="text-sm font-semibold text-foreground">Request Parameters</h3>
                <div className="overflow-x-auto border border-border rounded-lg">
                  <table className="w-full text-left border-collapse text-xs">
                    <thead>
                      <tr className="border-b border-border bg-muted/40 text-muted-foreground">
                        <th className="py-2.5 px-3 font-medium">Field</th>
                        <th className="py-2.5 px-3 font-medium">Type</th>
                        <th className="py-2.5 px-3 font-medium">Requirement</th>
                        <th className="py-2.5 px-3 font-medium">Description</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-border">
                      {activeTopic.params.map((param) => (
                        <tr key={param.name}>
                          <td className="py-2.5 px-3 font-mono font-medium text-foreground whitespace-nowrap">
                            {param.name}
                          </td>
                          <td className="py-2.5 px-3 font-mono text-muted-foreground whitespace-nowrap">
                            {param.type}
                          </td>
                          <td className="py-2.5 px-3 whitespace-nowrap">
                            <span
                              className={
                                param.required
                                  ? 'text-[#E83C00] font-medium'
                                  : 'text-muted-foreground'
                              }
                            >
                              {param.required ? 'Required' : 'Optional'}
                            </span>
                          </td>
                          <td className="py-2.5 px-3 text-muted-foreground">{param.description}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}

            {/* Interactive Code Examples */}
            <div className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Terminal className="w-4 h-4 text-muted-foreground" />
                  <h3 className="text-sm font-semibold text-foreground">Code Example</h3>
                </div>
                <div className="flex items-center gap-2">
                  <div className="flex items-center p-0.5 rounded-lg bg-muted border border-border">
                    {(['curl', 'python', 'javascript'] as CodeLang[]).map((lang) => (
                      <button
                        key={lang}
                        type="button"
                        onClick={() => setCodeLang(lang)}
                        className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors ${
                          codeLang === lang
                            ? 'bg-background text-foreground shadow-xs'
                            : 'text-muted-foreground hover:text-foreground'
                        }`}
                      >
                        {lang === 'curl' ? 'cURL' : lang === 'python' ? 'Python' : 'JavaScript'}
                      </button>
                    ))}
                  </div>
                  <button
                    type="button"
                    onClick={() => copyText(`code-${activeTopic.id}-${codeLang}`, snippets[codeLang])}
                    className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border border-border bg-background hover:bg-muted text-xs font-medium text-foreground transition-colors"
                  >
                    {copiedKey === `code-${activeTopic.id}-${codeLang}` ? (
                      <>
                        <Check className="w-3.5 h-3.5 text-emerald-600" />
                        <span>Copied</span>
                      </>
                    ) : (
                      <>
                        <Copy className="w-3.5 h-3.5" />
                        <span>Copy</span>
                      </>
                    )}
                  </button>
                </div>
              </div>

              <pre className="p-4 rounded-xl bg-slate-950 text-slate-100 text-xs font-mono overflow-x-auto leading-relaxed border border-slate-800">
                <code>{snippets[codeLang]}</code>
              </pre>
            </div>

            {/* Live Verification Runner */}
            {activeTopic.liveTest && (
              <div className="space-y-3 pt-2 border-t border-border">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Server className="w-4 h-4 text-muted-foreground" />
                    <span className="text-sm font-semibold text-foreground">Live Endpoint Verification</span>
                  </div>
                  <button
                    type="button"
                    onClick={runLiveTest}
                    disabled={liveLoading}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-900 text-xs font-medium hover:opacity-90 disabled:opacity-50 transition-opacity"
                  >
                    <Play className="w-3 h-3" />
                    <span>{liveLoading ? 'Running...' : 'Run Live Request'}</span>
                  </button>
                </div>

                {liveResponse && (
                  <div className="space-y-1.5">
                    <div className="text-xs text-muted-foreground font-mono">
                      HTTP {liveStatus} · Live Server Output
                    </div>
                    <pre className="p-4 rounded-xl bg-slate-950 text-emerald-300 text-xs font-mono overflow-x-auto max-h-72 border border-slate-800">
                      <code>{liveResponse}</code>
                    </pre>
                  </div>
                )}
              </div>
            )}

            {/* Sample 200 JSON Response */}
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <Code2 className="w-4 h-4 text-muted-foreground" />
                  <h3 className="text-sm font-semibold text-foreground">Sample Response (200 OK)</h3>
                </div>
                <button
                  type="button"
                  onClick={() =>
                    copyText(`resp-${activeTopic.id}`, JSON.stringify(activeTopic.sampleResponse, null, 2))
                  }
                  className="inline-flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground"
                >
                  {copiedKey === `resp-${activeTopic.id}` ? (
                    <>
                      <Check className="w-3.5 h-3.5 text-emerald-600" />
                      <span>Copied</span>
                    </>
                  ) : (
                    <>
                      <Copy className="w-3.5 h-3.5" />
                      <span>Copy JSON</span>
                    </>
                  )}
                </button>
              </div>
              <pre className="p-4 rounded-xl bg-slate-950 text-slate-200 text-xs font-mono overflow-x-auto leading-relaxed border border-slate-800">
                <code>{JSON.stringify(activeTopic.sampleResponse, null, 2)}</code>
              </pre>
            </div>
          </section>

          {/* Error Status Reference */}
          <section className="p-6 rounded-xl border border-border bg-card space-y-4">
            <div>
              <h3 className="text-base font-semibold text-foreground">HTTP Status & Error Codes</h3>
              <p className="text-xs text-muted-foreground mt-0.5">
                All error responses return structured JSON containing an error message and optional validation details.
              </p>
            </div>
            <div className="overflow-x-auto border border-border rounded-lg">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-border bg-muted/40 text-muted-foreground">
                    <th className="py-2.5 px-3 font-medium">Status</th>
                    <th className="py-2.5 px-3 font-medium">Meaning</th>
                    <th className="py-2.5 px-3 font-medium">Details</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {ERROR_REFERENCE.map((err) => (
                    <tr key={err.code}>
                      <td className="py-2.5 px-3 font-mono font-semibold text-foreground tabular-nums">
                        {err.code}
                      </td>
                      <td className="py-2.5 px-3 font-medium text-foreground whitespace-nowrap">
                        {err.title}
                      </td>
                      <td className="py-2.5 px-3 text-muted-foreground">{err.description}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </main>
      </div>
    </div>
  );
}
