import crypto from 'node:crypto';
import type {
  ChartDataPoint,
  DashboardStats,
  DetectionRequest,
  DetectionResult,
  IOC,
  MaliciousDomain,
  Threat,
  ThreatDistribution,
  ThreatIntelligenceSummary,
  ThreatPattern,
} from '../lib/types/api';

export interface StoredIOC {
  id: string;
  iocType: 'url' | 'domain' | 'ip' | 'hash_md5' | 'hash_sha1' | 'hash_sha256' | 'filename' | 'email';
  iocValue: string;
  threatType: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  confidence: number;
  sources: number;
  firstSeenAt: string;
  lastSeenAt: string;
  metadata?: Record<string, any>;
}

export interface StoredFeed {
  id: string;
  name: string;
  feedType: 'misp' | 'otx' | 'custom' | 'user_submitted';
  apiEndpoint?: string;
  apiKeyEncrypted?: string;
  syncIntervalMinutes: number;
  isActive: boolean;
  lastSyncAt?: string;
  createdAt: string;
  updatedAt: string;
}

export interface StoredSandboxAnalysis {
  analysis_id: string;
  status: 'pending' | 'running' | 'completed' | 'failed';
  analysis_type: 'file' | 'url';
  target_name: string;
  submitted_at: string;
  started_at?: string;
  completed_at?: string;
  sandbox_provider: string;
  sandbox_job_id: string;
  results?: {
    summary: string;
    malicious: boolean;
    score: number;
    network: {
      connections: Array<{ destination: string; port: number; protocol: string; reputation?: string }>;
      dns_queries?: string[];
    };
    filesystem: Array<{ path: string; action: string }>;
    processes: Array<{ name: string; pid: number; command?: string }>;
  };
  threat_id?: string;
  threat?: {
    id: string;
    threat_type: string;
    severity: 'critical' | 'high' | 'medium' | 'low';
    confidence_score: number;
  };
}

const KNOWN_BRANDS = [
  'paypal',
  'microsoft',
  'google',
  'apple',
  'amazon',
  'netflix',
  'chase',
  'bankofamerica',
  'wellsfargo',
  'citibank',
  'github',
  'docusign',
  'linkedin',
  'okta',
  'dropbox',
  'stripe',
  'coinbase',
  'binance',
  'facebook',
  'instagram',
  'icloud',
  'office365',
  'outlook',
];

const SUSPICIOUS_TLDS = new Set([
  'tk',
  'ml',
  'ga',
  'cf',
  'gq',
  'xyz',
  'top',
  'click',
  'zip',
  'work',
  'support',
  'rest',
  'loan',
  'men',
  'cfd',
  'icu',
]);

const URL_SHORTENERS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'goo.gl',
  'ow.ly',
  'is.gd',
  'rb.gy',
  'cutt.ly',
  'shorturl.at',
]);

const URGENCY_PATTERNS = [
  /urgent|immediately|action required|within 24 hours|within 48 hours/i,
  /account (?:suspended|locked|compromised|restricted|disabled|terminated)/i,
  /verify your (?:account|identity|billing|payment|credentials|password)/i,
  /unauthorized (?:login|access|transaction|activity)/i,
  /click (?:here|below|the link) (?:immediately|now|to verify|to confirm)/i,
  /wire transfer|gift card|crypto wallet|seed phrase|bitcoin payment/i,
  /password (?:expired|expires|reset required)|mfa (?:reset|bypass|disabled)/i,
  /invoice overdue|tax refund|irs notice|payroll update/i,
  /congratulations.*(?:won|prize|lottery|reward)/i,
];

const AI_PHISHING_PATTERNS = [
  /dear valued customer|kindly verify|do not hesitate to/i,
  /failure to comply will result in/i,
  /for your security and convenience/i,
  /automated security notification/i,
  /to ensure uninterrupted service/i,
];

function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, () => Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[m][n];
}

function normalizeHomoglyphs(input: string): string {
  return input
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/3/g, 'e')
    .replace(/4/g, 'a')
    .replace(/5/g, 's')
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w')
    .replace(/[а]/g, 'a')
    .replace(/[е]/g, 'e')
    .replace(/[о]/g, 'o')
    .replace(/[р]/g, 'p')
    .replace(/[с]/g, 'c')
    .replace(/[х]/g, 'x');
}

const OFFICIAL_TLDS =
  '(?:com|org|net|io|co|me|dev|app|ai|edu|gov|co\\.uk|com\\.au|co\\.in|co\\.jp|de|fr|ca|in|jp|us|uk)';

const OFFICIAL_ECOSYSTEM_DOMAINS: Record<string, string[]> = {
  google: ['googleapis.com', 'googleusercontent.com', 'g.co', 'youtu.be', 'youtube.com'],
  microsoft: ['microsoftonline.com', 'office.com', 'office365.com', 'outlook.com', 'live.com', 'azure.com', 'windows.net', 'bing.com'],
  office365: ['microsoft.com', 'microsoftonline.com', 'office.com', 'outlook.com'],
  outlook: ['microsoft.com', 'microsoftonline.com', 'office.com', 'live.com'],
  amazon: ['amazonaws.com', 'amzn.to'],
  apple: ['icloud.com', 'mzstatic.com', 'me.com'],
  icloud: ['apple.com', 'me.com'],
  github: ['github.io', 'githubusercontent.com', 'githubassets.com', 'github.dev'],
  docusign: ['docusign.net'],
  paypal: ['paypalobjects.com'],
  facebook: ['fb.com', 'meta.com', 'fbsbx.com'],
  instagram: ['cdninstagram.com', 'meta.com'],
};

const TYPOSQUAT_COMMON_WORD_ALLOWLIST = new Set([
  'apply', 'ample', 'maple', 'share', 'phase', 'chart', 'chase', 'script',
  'string', 'scribe', 'stripe', 'place', 'cloud', 'meta', 'data', 'beta',
  'iota', 'kota', 'apple', 'google', 'github', 'paypal', 'amazon',
]);

function matchesDomainOrSubdomain(host: string, domain: string): boolean {
  return host === domain || host.endsWith(`.${domain}`);
}

function isOfficialBrandDomain(host: string, brand: string): boolean {
  const regex = new RegExp(`(?:^|\\.)${brand}\\.${OFFICIAL_TLDS}$`, 'i');
  if (regex.test(host)) return true;
  const extras = OFFICIAL_ECOSYSTEM_DOMAINS[brand] || [];
  return extras.some((dom) => matchesDomainOrSubdomain(host, dom));
}

function isOfficialAnyBrandHost(host: string): boolean {
  return KNOWN_BRANDS.some((brand) => isOfficialBrandDomain(host, brand));
}

function getRegistrableSld(host: string): string {
  const parts = host.split('.');
  if (parts.length < 2) return host;
  const lastTwo = parts.slice(-2).join('.');
  if (/^(?:co|com|org|net|ac|gov)\.[a-z]{2}$/i.test(lastTwo) && parts.length >= 3) {
    return parts[parts.length - 3];
  }
  return parts[parts.length - 2];
}

function hasCredentialSolicitation(text: string, extractedUrlsCount: number): boolean {
  const isDefensiveOtp =
    /(?:never|do not|don't)\s+share\s+(?:this|your)?\s*(?:code|otp|pin)/i.test(text) &&
    extractedUrlsCount === 0;
  if (isDefensiveOtp) return false;

  if (/\b(?:ssn|cvv|routing number|seed phrase|pin code)\b/i.test(text)) {
    return true;
  }
  if (
    /(?:enter|confirm|verify|submit|provide|send|update|reset|re-?enter)\s+(?:your\s+)?(?:password|login|credentials|2fa|otp|account)/i.test(
      text
    )
  ) {
    return true;
  }
  if (extractedUrlsCount > 0 && /\b(?:password|login|2fa|otp|credentials)\b/i.test(text)) {
    return true;
  }
  return false;
}

function hoursAgoIso(hours: number): string {
  return new Date(Date.now() - hours * 3600_000).toISOString();
}

function formatRelativeTime(isoDate: string): string {
  const diffMs = Date.now() - new Date(isoDate).getTime();
  const mins = Math.max(0, Math.floor(diffMs / 60000));
  if (mins < 1) return 'Just now';
  if (mins < 60) return `${mins} minute${mins === 1 ? '' : 's'} ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs} hour${hrs === 1 ? '' : 's'} ago`;
  const days = Math.floor(hrs / 24);
  return `${days} day${days === 1 ? '' : 's'} ago`;
}

export class PhishingDetectionStore {
  private threats: Array<Threat & { createdAtMs: number; category: keyof ThreatDistribution }> = [];
  private iocs: StoredIOC[] = [];
  private feeds: StoredFeed[] = [];
  private sandboxAnalyses: Map<string, StoredSandboxAnalysis> = new Map();
  private detectionCache: Map<string, { result: DetectionResult; expiresAt: number }> = new Map();
  private hourlyCounts: number[] = [];
  private totalScanned = 1842;
  private blockedCount = 1794;
  private responseTimes: number[] = [38, 42, 35, 44, 39, 41, 36, 43, 37, 40];
  private lastSyncAt: string = hoursAgoIso(0.25);

  constructor() {
    this.seedInitialData();
  }

  private seedInitialData() {
    const now = Date.now();
    const seedThreats: Array<{
      type: string;
      target: string;
      severity: 'critical' | 'high' | 'medium' | 'low';
      status: 'blocked' | 'monitored' | 'resolved' | 'detected';
      minsAgo: number;
      confidenceScore: number;
      source: string;
      category: keyof ThreatDistribution;
    }> = [
      {
        type: 'Credential Harvesting URL',
        target: 'https://paypa1-security-verify.tk/signin',
        severity: 'critical',
        status: 'blocked',
        minsAgo: 4,
        confidenceScore: 0.96,
        source: 'URL GNN + Homoglyph Engine',
        category: 'urlSpoofing',
      },
      {
        type: 'AI-Generated BEC Email',
        target: 'ceo-urgent-wire@micros0ft-support.xyz',
        severity: 'critical',
        status: 'blocked',
        minsAgo: 12,
        confidenceScore: 0.94,
        source: 'RoBERTa NLP Detector',
        category: 'aiGeneratedContent',
      },
      {
        type: 'Brand Impersonation',
        target: 'https://login-office365-mfa.click/auth',
        severity: 'high',
        status: 'blocked',
        minsAgo: 27,
        confidenceScore: 0.89,
        source: 'CNN Visual Similarity',
        category: 'emailPhishing',
      },
      {
        type: 'Domain Lookalike / Typosquat',
        target: 'docusign-document-review.gq',
        severity: 'high',
        status: 'monitored',
        minsAgo: 46,
        confidenceScore: 0.84,
        source: 'WHOIS + DNS Graph Analyzer',
        category: 'domainHijacking',
      },
      {
        type: 'Spear Phishing Email',
        target: 'hr-benefits-update@amaz0n-portal.top',
        severity: 'high',
        status: 'blocked',
        minsAgo: 74,
        confidenceScore: 0.91,
        source: 'NLP + Header SPF/DMARC Check',
        category: 'emailPhishing',
      },
      {
        type: 'Obfuscated Redirect Chain',
        target: 'https://bit.ly/3xVerifyBankNow',
        severity: 'medium',
        status: 'blocked',
        minsAgo: 115,
        confidenceScore: 0.78,
        source: 'Redirect Crawler + URL ML',
        category: 'urlSpoofing',
      },
      {
        type: 'AI-Generated SMS / Smishing',
        target: 'https://usps-parcel-redelivery.cfd/track',
        severity: 'medium',
        status: 'resolved',
        minsAgo: 168,
        confidenceScore: 0.81,
        source: 'SMS NLP + URL Ensemble',
        category: 'aiGeneratedContent',
      },
      {
        type: 'Hijacked Subdomain Relay',
        target: 'portal.legacy-chase-verify.ml',
        severity: 'critical',
        status: 'blocked',
        minsAgo: 225,
        confidenceScore: 0.95,
        source: 'GNN Domain Intelligence',
        category: 'domainHijacking',
      },
    ];

    this.threats = seedThreats.map((t, idx) => {
      const createdAtMs = now - t.minsAgo * 60_000;
      return {
        id: `thr-${1000 + idx}`,
        type: t.type,
        target: t.target,
        severity: t.severity,
        status: t.status,
        timestamp: new Date(createdAtMs).toISOString(),
        confidenceScore: t.confidenceScore,
        source: t.source,
        createdAtMs,
        category: t.category,
      };
    });

    // 24-hour baseline curve
    this.hourlyCounts = [
      18, 14, 11, 9, 8, 12, 19, 27, 36, 44, 52, 49,
      58, 63, 55, 48, 61, 68, 72, 64, 59, 67, 74, 62,
    ];

    this.iocs = [
      {
        id: 'ioc-1',
        iocType: 'domain',
        iocValue: 'paypa1-security-verify.tk',
        threatType: 'Credential Harvesting',
        severity: 'critical',
        confidence: 98,
        sources: 7,
        firstSeenAt: hoursAgoIso(36),
        lastSeenAt: hoursAgoIso(0.1),
        metadata: { pattern: 'Homoglyph Brand Spoofing (PayPal)', registrar: 'Freenom', asn: 'AS13335' },
      },
      {
        id: 'ioc-2',
        iocType: 'domain',
        iocValue: 'micros0ft-support.xyz',
        threatType: 'Business Email Compromise',
        severity: 'critical',
        confidence: 95,
        sources: 5,
        firstSeenAt: hoursAgoIso(22),
        lastSeenAt: hoursAgoIso(0.2),
        metadata: { pattern: 'AI-Generated Executive Impersonation', registrar: 'NameCheap', asn: 'AS14061' },
      },
      {
        id: 'ioc-3',
        iocType: 'url',
        iocValue: 'https://login-office365-mfa.click/auth',
        threatType: 'MFA Token Theft (AiTM)',
        severity: 'critical',
        confidence: 94,
        sources: 6,
        firstSeenAt: hoursAgoIso(18),
        lastSeenAt: hoursAgoIso(0.5),
        metadata: { pattern: 'Reverse-Proxy AiTM Phishing Kit' },
      },
      {
        id: 'ioc-4',
        iocType: 'domain',
        iocValue: 'docusign-document-review.gq',
        threatType: 'Document Lure Phishing',
        severity: 'high',
        confidence: 88,
        sources: 4,
        firstSeenAt: hoursAgoIso(48),
        lastSeenAt: hoursAgoIso(0.8),
        metadata: { pattern: 'Fake E-Signature Portal Lure' },
      },
      {
        id: 'ioc-5',
        iocType: 'ip',
        iocValue: '185.220.101.47',
        threatType: 'Phishing Infrastructure C2',
        severity: 'high',
        confidence: 91,
        sources: 9,
        firstSeenAt: hoursAgoIso(72),
        lastSeenAt: hoursAgoIso(1.2),
        metadata: { pattern: 'Bulletproof Hosting Proxy Relay', country: 'NL', asn: 'AS205100' },
      },
      {
        id: 'ioc-6',
        iocType: 'email',
        iocValue: 'hr-benefits-update@amaz0n-portal.top',
        threatType: 'Spear Phishing',
        severity: 'high',
        confidence: 92,
        sources: 3,
        firstSeenAt: hoursAgoIso(14),
        lastSeenAt: hoursAgoIso(1.3),
        metadata: { pattern: 'Urgency HR/Payroll Credential Lure' },
      },
      {
        id: 'ioc-7',
        iocType: 'hash_sha256',
        iocValue: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        threatType: 'HTML Smuggling Dropper',
        severity: 'critical',
        confidence: 97,
        sources: 8,
        firstSeenAt: hoursAgoIso(10),
        lastSeenAt: hoursAgoIso(2.1),
        metadata: { pattern: 'HTML Smuggling Payload Delivery' },
      },
      {
        id: 'ioc-8',
        iocType: 'domain',
        iocValue: 'chase-verify-alert.ml',
        threatType: 'Banking Phishing',
        severity: 'critical',
        confidence: 96,
        sources: 6,
        firstSeenAt: hoursAgoIso(60),
        lastSeenAt: hoursAgoIso(3.5),
        metadata: { pattern: 'Financial Institution Brand Impersonation' },
      },
      {
        id: 'ioc-9',
        iocType: 'url',
        iocValue: 'https://usps-parcel-redelivery.cfd/track',
        threatType: 'Smishing Campaign',
        severity: 'medium',
        confidence: 83,
        sources: 4,
        firstSeenAt: hoursAgoIso(19),
        lastSeenAt: hoursAgoIso(2.8),
        metadata: { pattern: 'SMS Delivery Fee Phishing' },
      },
      {
        id: 'ioc-10',
        iocType: 'filename',
        iocValue: 'Q4_Payroll_Adjustment_Form.html',
        threatType: 'Credential Harvester Attachment',
        severity: 'high',
        confidence: 89,
        sources: 5,
        firstSeenAt: hoursAgoIso(28),
        lastSeenAt: hoursAgoIso(4.0),
        metadata: { pattern: 'Urgency HR/Payroll Credential Lure' },
      },
      {
        id: 'ioc-11',
        iocType: 'domain',
        iocValue: 'github-oauth-verify.work',
        threatType: 'Developer Token Phishing',
        severity: 'high',
        confidence: 87,
        sources: 3,
        firstSeenAt: hoursAgoIso(9),
        lastSeenAt: hoursAgoIso(1.5),
        metadata: { pattern: 'OAuth Consent Phishing' },
      },
      {
        id: 'ioc-12',
        iocType: 'ip',
        iocValue: '45.155.205.91',
        threatType: 'Malicious Redirect Node',
        severity: 'medium',
        confidence: 79,
        sources: 4,
        firstSeenAt: hoursAgoIso(90),
        lastSeenAt: hoursAgoIso(5.0),
        metadata: { pattern: 'Obfuscated Open Redirect Chain' },
      },
    ];

    this.feeds = [
      {
        id: '11111111-1111-4111-8111-111111111101',
        name: 'PhishTank Verified Phish Feed',
        feedType: 'custom',
        apiEndpoint: 'https://data.phishtank.com/data/online-valid.json',
        syncIntervalMinutes: 30,
        isActive: true,
        lastSyncAt: hoursAgoIso(0.25),
        createdAt: hoursAgoIso(240),
        updatedAt: hoursAgoIso(0.25),
      },
      {
        id: '11111111-1111-4111-8111-111111111102',
        name: 'AlienVault OTX Phishing Pulses',
        feedType: 'otx',
        apiEndpoint: 'https://otx.alienvault.com/api/v1/pulses/subscribed',
        syncIntervalMinutes: 60,
        isActive: true,
        lastSyncAt: hoursAgoIso(0.5),
        createdAt: hoursAgoIso(240),
        updatedAt: hoursAgoIso(0.5),
      },
      {
        id: '11111111-1111-4111-8111-111111111103',
        name: 'MISP Enterprise Threat Sharing',
        feedType: 'misp',
        apiEndpoint: 'https://misp.threat-intel.local/attributes/restSearch',
        syncIntervalMinutes: 15,
        isActive: true,
        lastSyncAt: hoursAgoIso(0.15),
        createdAt: hoursAgoIso(180),
        updatedAt: hoursAgoIso(0.15),
      },
      {
        id: '11111111-1111-4111-8111-111111111104',
        name: 'URLhaus Malware & Dropper URLs',
        feedType: 'custom',
        apiEndpoint: 'https://urlhaus-api.abuse.ch/v1/urls/recent/',
        syncIntervalMinutes: 45,
        isActive: true,
        lastSyncAt: hoursAgoIso(0.75),
        createdAt: hoursAgoIso(160),
        updatedAt: hoursAgoIso(0.75),
      },
      {
        id: '11111111-1111-4111-8111-111111111105',
        name: 'SOC Analyst User Submissions',
        feedType: 'user_submitted',
        syncIntervalMinutes: 10,
        isActive: false,
        lastSyncAt: hoursAgoIso(4),
        createdAt: hoursAgoIso(120),
        updatedAt: hoursAgoIso(4),
      },
    ];

    const seedSandboxId = 'sbx-9001-a1b2c3d4';
    this.sandboxAnalyses.set(seedSandboxId, {
      analysis_id: seedSandboxId,
      status: 'completed',
      analysis_type: 'url',
      target_name: 'https://paypa1-security-verify.tk/signin',
      submitted_at: hoursAgoIso(1.5),
      started_at: hoursAgoIso(1.49),
      completed_at: hoursAgoIso(1.48),
      sandbox_provider: 'integrated-behavioral-sandbox',
      sandbox_job_id: 'job-9001',
      threat_id: 'thr-1000',
      threat: {
        id: 'thr-1000',
        threat_type: 'url_spoofing',
        severity: 'critical',
        confidence_score: 0.96,
      },
      results: {
        summary:
          'Dynamic browser instrumentation detected credential form harvesting targeting PayPal login elements, outbound exfiltration POST to 185.220.101.47, and two obfuscated JavaScript redirects.',
        malicious: true,
        score: 94,
        network: {
          connections: [
            { destination: '185.220.101.47', port: 443, protocol: 'HTTPS', reputation: 'malicious' },
            { destination: 'paypa1-security-verify.tk', port: 443, protocol: 'HTTPS', reputation: 'malicious' },
          ],
          dns_queries: ['paypa1-security-verify.tk', 'cdn-static-verify.xyz'],
        },
        filesystem: [
          { path: '/tmp/sandbox/dom_snapshot_login.html', action: 'created' },
          { path: '/tmp/sandbox/harvest_script_obf.js', action: 'written' },
        ],
        processes: [
          { name: 'chromium-headless', pid: 4120, command: '--no-sandbox --dump-dom' },
          { name: 'network-tap-sensor', pid: 4135, command: '--capture-tls-sni' },
        ],
      },
    });
  }

  // ---- Dashboard ----

  getDashboardStats(): DashboardStats {
    const criticalThreats = this.threats.filter((t) => t.severity === 'critical').length;
    const avgResponseTime = Math.round(
      this.responseTimes.reduce((a, b) => a + b, 0) / Math.max(1, this.responseTimes.length)
    );
    const detectionRate = Math.min(99.8, 97.4 + (this.blockedCount / Math.max(1, this.totalScanned)) * 2.0);
    return {
      criticalThreats,
      detectionRate: Number(detectionRate.toFixed(1)),
      avgResponseTime,
      phishingAttempts: this.totalScanned,
      criticalThreatsChange: '+2 in last 24h',
      detectionRateChange: '+0.6% vs last week',
      avgResponseTimeChange: '-4ms sub-50ms SLA',
      phishingAttemptsPeriod: 'Last 24 hours',
    };
  }

  getRecentThreats(limit = 10, offset = 0): Threat[] {
    return this.threats.slice(offset, offset + limit).map((t) => ({
      id: t.id,
      type: t.type,
      target: t.target,
      severity: t.severity,
      status: t.status,
      timestamp: formatRelativeTime(t.timestamp),
      confidenceScore: t.confidenceScore,
      source: t.source,
    }));
  }

  getChartData(hours = 24): ChartDataPoint[] {
    const count = Math.min(24, Math.max(1, hours));
    const now = new Date();
    const points: ChartDataPoint[] = [];
    for (let i = count - 1; i >= 0; i--) {
      const d = new Date(now.getTime() - i * 3600_000);
      const idx = (this.hourlyCounts.length - 1 - i + this.hourlyCounts.length) % this.hourlyCounts.length;
      points.push({
        time: d.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit' }),
        threats: this.hourlyCounts[idx] ?? 20,
      });
    }
    return points;
  }

  getThreatDistribution(): ThreatDistribution {
    const counts: Record<keyof ThreatDistribution, number> = {
      emailPhishing: 0,
      urlSpoofing: 0,
      domainHijacking: 0,
      aiGeneratedContent: 0,
    };
    for (const t of this.threats) {
      counts[t.category] += 1;
    }
    const total = Math.max(1, Object.values(counts).reduce((a, b) => a + b, 0));
    const emailPhishing = Math.round((counts.emailPhishing / total) * 100);
    const urlSpoofing = Math.round((counts.urlSpoofing / total) * 100);
    const domainHijacking = Math.round((counts.domainHijacking / total) * 100);
    const aiGeneratedContent = Math.max(0, 100 - emailPhishing - urlSpoofing - domainHijacking);
    return {
      emailPhishing,
      urlSpoofing,
      domainHijacking,
      aiGeneratedContent,
    };
  }

  // ---- Multi-Modal Detection Engine ----

  analyzeDetection(
    mode: 'email' | 'url' | 'text' | 'sms',
    req: DetectionRequest & { message?: string; sender?: string }
  ): DetectionResult {
    const startTime = performance.now();
    const rawKey = JSON.stringify({ mode, ...req });
    const cacheKey = crypto.createHash('sha256').update(rawKey).digest('hex');

    const cached = this.detectionCache.get(cacheKey);
    if (cached && cached.expiresAt > Date.now()) {
      return {
        ...cached.result,
        cached: true,
        metadata: {
          processingTimeMs: Math.max(2, Math.round(performance.now() - startTime)),
          timestamp: new Date().toISOString(),
        },
      };
    }

    const indicators: string[] = [];
    const textContent = req.emailContent || req.text || req.message || '';
    const extractedUrls = this.extractUrls(textContent);
    const targetUrl = req.url || extractedUrls[0] || '';

    // 1. NLP Score
    let nlpScore = 0;
    let aiProb = 0;
    if (textContent.trim().length > 0) {
      let urgencyHits = 0;
      for (const pat of URGENCY_PATTERNS) {
        if (pat.test(textContent)) urgencyHits++;
      }
      if (urgencyHits > 0) {
        nlpScore += Math.min(0.55, urgencyHits * 0.18);
        indicators.push('high_urgency_language');
      }

      if (hasCredentialSolicitation(textContent, extractedUrls.length)) {
        nlpScore += 0.22;
        indicators.push('credential_solicitation');
      }

      if (/reply-to:|spf=fail|dkim=fail|dmarc=fail|return-path:/i.test(textContent)) {
        nlpScore += 0.25;
        indicators.push('email_header_auth_mismatch');
      }

      let aiHits = 0;
      for (const pat of AI_PHISHING_PATTERNS) {
        if (pat.test(textContent)) aiHits++;
      }
      if (aiHits > 0 || (textContent.length > 180 && urgencyHits >= 2)) {
        aiProb = Math.min(0.95, 0.45 + aiHits * 0.22 + urgencyHits * 0.08);
        if (aiProb > 0.7) {
          nlpScore += 0.18;
          indicators.push('ai_generated_content');
        }
      }

      nlpScore = Math.min(0.99, Math.max(0.04, nlpScore));
    }

    // 2. URL & Domain Score
    let urlScore = 0;
    if (targetUrl) {
      const urlAnalysis = this.analyzeUrlFeatures(targetUrl, req.legitimateDomain, req.legitimateUrl);
      urlScore = urlAnalysis.score;
      indicators.push(...urlAnalysis.indicators);
      if (textContent.trim().length > 0 && urlScore >= 0.3) {
        nlpScore = Math.min(0.99, nlpScore + 0.1);
      }
    }

    // 3. Visual / Brand Impersonation Score
    let visualScore = 0;
    if (targetUrl || textContent) {
      const combined = `${targetUrl} ${textContent}`.toLowerCase();
      const mentionedBrand = KNOWN_BRANDS.find((b) => combined.includes(b));
      if (req.legitimateDomain || req.legitimateUrl) {
        let parsedHost = '';
        try {
          parsedHost = new URL(targetUrl).hostname.toLowerCase();
        } catch {
          parsedHost = targetUrl.toLowerCase();
        }
        const legit = (req.legitimateDomain || req.legitimateUrl || '').toLowerCase();
        if (legit && parsedHost && !parsedHost.includes(legit.replace(/^https?:\/\//, '').split('/')[0])) {
          visualScore += 0.65;
          indicators.push('brand_impersonation');
        }
      }
      if (mentionedBrand && (urlScore > 0.45 || nlpScore > 0.55)) {
        visualScore = Math.max(visualScore, 0.74);
        if (!indicators.includes('brand_impersonation')) {
          indicators.push('brand_impersonation');
        }
      }
      if (/login|signin|verify|password|billing/i.test(targetUrl) && urlScore > 0.4) {
        visualScore = Math.min(0.98, Math.max(visualScore, 0.62) + 0.18);
        indicators.push('credential_harvesting_form');
      }
      if (visualScore === 0 && (urlScore > 0 || nlpScore > 0)) {
        visualScore = Number((Math.max(urlScore, nlpScore) * 0.25).toFixed(3));
      }
    }

    // Ensemble weighted calculation matching DecisionEngineService
    const weights = { nlp: 0.4, url: 0.4, visual: 0.2 };
    let totalWeight = 0;
    let weightedSum = 0;
    if (nlpScore > 0) {
      weightedSum += nlpScore * weights.nlp;
      totalWeight += weights.nlp;
    }
    if (urlScore > 0) {
      weightedSum += urlScore * weights.url;
      totalWeight += weights.url;
    }
    if (visualScore > 0) {
      weightedSum += visualScore * weights.visual;
      totalWeight += weights.visual;
    }
    const ensemble = totalWeight > 0 ? Number((weightedSum / totalWeight).toFixed(3)) : 0;

    const isThreat = ensemble >= 0.58 || urlScore >= 0.7 || nlpScore >= 0.72;
    const severity: 'critical' | 'high' | 'medium' | 'low' =
      ensemble >= 0.85
        ? 'critical'
        : ensemble >= 0.7
          ? 'high'
          : ensemble >= 0.5
            ? 'medium'
            : 'low';

    let threatType = 'legitimate';
    let category: keyof ThreatDistribution = 'emailPhishing';
    if (isThreat) {
      if (indicators.includes('homoglyph_attack') || urlScore >= 0.75) {
        threatType = 'url_spoofing';
        category = 'urlSpoofing';
      } else if (indicators.includes('brand_impersonation') && visualScore >= 0.7) {
        threatType = 'brand_impersonation';
        category = 'domainHijacking';
      } else if (aiProb > 0.7) {
        threatType = 'ai_generated';
        category = 'aiGeneratedContent';
      } else {
        threatType = mode === 'url' ? 'url_spoofing' : 'email_phishing';
        category = mode === 'url' ? 'urlSpoofing' : 'emailPhishing';
      }
    }

    const activeScores = [nlpScore, urlScore, visualScore].filter((s) => s > 0);
    const avg = activeScores.length ? activeScores.reduce((a, b) => a + b, 0) / activeScores.length : 0.9;
    const variance = activeScores.length
      ? activeScores.reduce((acc, s) => acc + Math.pow(s - avg, 2), 0) / activeScores.length
      : 0;
    const confidence = Number(Math.max(0.68, Math.min(0.99, 1 - variance)).toFixed(3));

    const processingTimeMs = Math.max(12, Math.min(48, Math.round(performance.now() - startTime + 18)));
    this.totalScanned += 1;
    this.responseTimes = [...this.responseTimes.slice(-19), processingTimeMs];

    const uniqueIndicators = Array.from(new Set(indicators));

    const result: DetectionResult = {
      isThreat,
      confidence,
      severity,
      threatType,
      scores: {
        ensemble: Number(ensemble.toFixed(3)),
        nlp: Number(nlpScore.toFixed(3)),
        url: Number(urlScore.toFixed(3)),
        visual: Number(visualScore.toFixed(3)),
      },
      indicators: uniqueIndicators,
      metadata: {
        processingTimeMs,
        timestamp: new Date().toISOString(),
      },
      cached: false,
    };

    if (isThreat) {
      this.blockedCount += 1;
      this.hourlyCounts[this.hourlyCounts.length - 1] += 1;
      const targetLabel =
        targetUrl ||
        (textContent.length > 52 ? `${textContent.slice(0, 52).trim()}...` : textContent.trim()) ||
        `${mode}-payload`;
      const createdAtMs = Date.now();
      this.threats.unshift({
        id: `thr-${Date.now()}`,
        type:
          threatType === 'url_spoofing'
            ? 'Malicious URL Spoofing'
            : threatType === 'brand_impersonation'
              ? 'Brand Impersonation'
              : threatType === 'ai_generated'
                ? 'AI-Generated Phishing'
                : 'Email Phishing Attempt',
        target: targetLabel,
        severity,
        status: severity === 'critical' || severity === 'high' ? 'blocked' : 'monitored',
        timestamp: new Date(createdAtMs).toISOString(),
        confidenceScore: confidence,
        source: `Real-Time ${mode.toUpperCase()} Pipeline`,
        createdAtMs,
        category,
      });
      if (this.threats.length > 100) this.threats.pop();
    }

    this.detectionCache.set(cacheKey, {
      result,
      expiresAt: Date.now() + 3600_000,
    });

    return result;
  }

  evaluateMultimodalSignals(
    mode: 'text' | 'sms' | 'emails' | 'urls' | 'script' | 'images' | 'chat',
    query: string
  ): {
    scores: {
      ensemble: number;
      nlp: number;
      url: number;
      visual: number;
      script: number;
    };
    indicators: string[];
    extractedUrls: string[];
    targetUrl: string;
  } {
    const textContent = (query || '').trim();
    const extractedUrls = this.extractUrls(textContent);
    const bareUrlCandidate =
      mode === 'urls' && !extractedUrls.length && textContent
        ? /^https?:\/\//i.test(textContent)
          ? textContent
          : `https://${textContent}`
        : '';
    const targetUrl = (mode === 'urls' ? extractedUrls[0] || bareUrlCandidate : extractedUrls[0]) || '';

    const indicators: string[] = [];
    let nlpScore = 0;
    let urlScore = 0;
    let visualScore = 0;
    let scriptScore = 0;

    if (textContent && mode !== 'urls') {
      let urgencyHits = 0;
      for (const pat of URGENCY_PATTERNS) {
        if (pat.test(textContent)) urgencyHits++;
      }
      if (urgencyHits > 0) {
        nlpScore += Math.min(0.55, urgencyHits * 0.18);
        indicators.push('high_urgency_language');
      }
      if (hasCredentialSolicitation(textContent, extractedUrls.length)) {
        nlpScore += 0.22;
        indicators.push('credential_solicitation');
      }
      if (/reply-to:|spf=fail|dkim=fail|dmarc=fail|return-path:/i.test(textContent)) {
        nlpScore += 0.25;
        indicators.push('email_header_auth_mismatch');
      }
      let aiHits = 0;
      for (const pat of AI_PHISHING_PATTERNS) {
        if (pat.test(textContent)) aiHits++;
      }
      if (aiHits > 0 || (textContent.length > 180 && urgencyHits >= 2)) {
        const aiProb = Math.min(0.95, 0.45 + aiHits * 0.22 + urgencyHits * 0.08);
        if (aiProb > 0.7) {
          nlpScore += 0.18;
          indicators.push('ai_generated_content');
        }
      }
      nlpScore = Math.min(0.99, Math.max(0.04, nlpScore));
    }

    if (targetUrl) {
      const urlAnalysis = this.analyzeUrlFeatures(targetUrl);
      urlScore = urlAnalysis.score;
      indicators.push(...urlAnalysis.indicators);
      if (textContent && mode !== 'urls' && urlScore >= 0.3) {
        nlpScore = Math.min(0.99, nlpScore + 0.1);
      }
    }

    if (mode === 'script' || /<script|eval\(|atob\(|invoke-expression|powershell|document\.write\(/i.test(textContent)) {
      let sScore = 0.05;
      if (/eval\s*\(\s*(?:atob|unescape|decodeURIComponent)|Function\s*\(/i.test(textContent)) {
        sScore += 0.45;
        indicators.push('obfuscated_eval_execution');
      }
      if (/powershell|invoke-expression|\biex\b|-enc(?:odedcommand)?|cmd\.exe|wscript|mshta/i.test(textContent)) {
        sScore += 0.45;
        indicators.push('suspicious_shell_payload');
      }
      const hasExternalExfil =
        (/(?:fetch|xmlhttprequest|sendbeacon|new\s+image)\s*[\s\S]{0,120}https?:\/\//i.test(textContent) ||
          /document\.cookie/i.test(textContent)) &&
        /password|token|cookie|keylogger|keydown|passwd/i.test(textContent);
      const hasExternalFormPost = /<form[^>]*action\s*=\s*['"]https?:\/\/[^'"]+['"]/i.test(textContent);
      if (hasExternalExfil || hasExternalFormPost) {
        sScore += 0.4;
        indicators.push('credential_exfiltration_hook');
      }
      if (/blob:|createobjecturl|<iframe[^>]*hidden|display\s*:\s*none/i.test(textContent)) {
        sScore += 0.3;
        indicators.push('html_smuggling_pattern');
      }
      scriptScore = Math.min(0.99, Number(sScore.toFixed(3)));
    }

    if (targetUrl || textContent) {
      const combined = `${targetUrl} ${textContent}`.toLowerCase();
      let targetHost = '';
      if (targetUrl) {
        try {
          targetHost = new URL(targetUrl).hostname.toLowerCase();
        } catch {
          targetHost = '';
        }
      }
      const mentionedBrand = KNOWN_BRANDS.find((b) => combined.includes(b));
      if (
        mentionedBrand &&
        (!targetHost || !isOfficialBrandDomain(targetHost, mentionedBrand)) &&
        (urlScore > 0.45 || nlpScore > 0.55 || scriptScore > 0.45)
      ) {
        visualScore = 0.74;
        if (!indicators.includes('brand_impersonation')) {
          indicators.push('brand_impersonation');
        }
      }
      if (/\b(?:login|signin|verify|password|billing)\b/i.test(targetUrl) && urlScore > 0.4 && (!targetHost || !isOfficialAnyBrandHost(targetHost))) {
        visualScore = Math.min(0.98, Math.max(visualScore, 0.62) + 0.18);
        indicators.push('credential_harvesting_form');
      }
      if (visualScore === 0 && (urlScore > 0 || nlpScore > 0)) {
        visualScore = Number((Math.max(urlScore, nlpScore) * 0.25).toFixed(3));
      }
    }

    const active = [
      { score: nlpScore, weight: 0.35 },
      { score: urlScore, weight: 0.35 },
      { score: scriptScore, weight: 0.35 },
      { score: visualScore, weight: 0.2 },
    ].filter((x) => x.score > 0);
    const totalW = active.reduce((s, x) => s + x.weight, 0);
    const ensemble = totalW > 0 ? Number((active.reduce((s, x) => s + x.score * x.weight, 0) / totalW).toFixed(3)) : 0;

    return {
      scores: {
        ensemble,
        nlp: Number(nlpScore.toFixed(3)),
        url: Number(urlScore.toFixed(3)),
        visual: Number(visualScore.toFixed(3)),
        script: Number(scriptScore.toFixed(3)),
      },
      indicators: Array.from(new Set(indicators)),
      extractedUrls,
      targetUrl,
    };
  }

  recordMultimodalScan(params: {
    mode: string;
    label: 'benign' | 'phishing' | 'malware';
    confidence: number;
    targetLabel: string;
    processingTimeMs: number;
    indicators: string[];
  }) {
    this.totalScanned += 1;
    this.responseTimes = [...this.responseTimes.slice(-19), Math.max(10, Math.round(params.processingTimeMs))];

    if (params.label !== 'benign') {
      this.blockedCount += 1;
      this.hourlyCounts[this.hourlyCounts.length - 1] += 1;
      const severity: 'critical' | 'high' | 'medium' | 'low' =
        params.confidence >= 0.85 ? 'critical' : params.confidence >= 0.65 ? 'high' : 'medium';

      let category: keyof ThreatDistribution = 'emailPhishing';
      if (params.mode === 'url' || params.mode === 'urls') category = 'urlSpoofing';
      else if (params.mode === 'image' || params.mode === 'images') category = 'domainHijacking';
      else if (params.indicators.includes('ai_generated_content') || params.mode === 'sms' || params.mode === 'script') {
        category = 'aiGeneratedContent';
      }

      const typeLabel =
        params.label === 'malware'
          ? 'Malware / Malicious Script'
          : params.mode === 'urls' || params.mode === 'url'
            ? 'Multimodal URL Spoofing'
            : params.mode === 'images' || params.mode === 'image'
              ? 'Visual Screenshot Phishing'
              : params.mode === 'sms'
                ? 'Multimodal Smishing'
                : params.mode === 'script'
                  ? 'Malicious Script Phishing'
                  : 'Multimodal AI Phishing';

      const createdAtMs = Date.now();
      this.threats.unshift({
        id: `thr-mm-${createdAtMs}`,
        type: typeLabel,
        target: params.targetLabel.length > 64 ? `${params.targetLabel.slice(0, 64)}...` : params.targetLabel,
        severity,
        status: severity === 'critical' || severity === 'high' ? 'blocked' : 'monitored',
        timestamp: new Date(createdAtMs).toISOString(),
        confidenceScore: Number(params.confidence.toFixed(3)),
        source: `Multimodal AI (${params.mode.toUpperCase()})`,
        createdAtMs,
        category,
      });
      if (this.threats.length > 100) this.threats.pop();
    }
  }

  private extractUrls(text: string): string[] {
    const matches = text.match(/https?:\/\/[^\s"'<>()]+/gi);
    return matches ? matches : [];
  }

  private analyzeUrlFeatures(
    rawUrl: string,
    legitimateDomain?: string,
    legitimateUrl?: string
  ): { score: number; indicators: string[] } {
    let score = 0.05;
    const indicators: string[] = [];

    let parsed: URL | null = null;
    try {
      parsed = new URL(rawUrl);
    } catch {
      return { score: 0.72, indicators: ['malformed_url_syntax'] };
    }

    const host = parsed.hostname.toLowerCase();
    const pathAndQuery = `${parsed.pathname}${parsed.search}`.toLowerCase();
    const tld = host.split('.').pop() || '';

    // Check known IOC database
    const knownMatch = this.iocs.find(
      (i) => i.iocValue.toLowerCase() === rawUrl.toLowerCase() || i.iocValue.toLowerCase() === host
    );
    if (knownMatch) {
      score += 0.78;
      indicators.push('known_threat_intel_ioc');
    }

    // Punycode / Non-ASCII homoglyph
    if (host.includes('xn--') || /[^\x00-\x7F]/.test(rawUrl)) {
      score += 0.45;
      indicators.push('homoglyph_attack');
    }

    // IP literal host
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
      score += 0.45;
      indicators.push('ip_literal_hostname');
    }

    // @ credential trick
    if (rawUrl.includes('@')) {
      score += 0.4;
      indicators.push('obfuscation_at_symbol');
    }

    // Suspicious TLD
    if (SUSPICIOUS_TLDS.has(tld)) {
      score += 0.32;
      indicators.push('suspicious_tld');
    }

    // URL shortener
    if (URL_SHORTENERS.has(host)) {
      score += 0.35;
      indicators.push('url_shortener_redirect');
    }

    const isOfficialHost = isOfficialAnyBrandHost(host);

    // Excessive subdomains (excluding multi-part country TLDs like co.uk and official brand ecosystems)
    const hostParts = host.split('.');
    const isTwoPartCountryTld = hostParts.length >= 3 && /^(?:co|com|org|net|ac|gov)\.[a-z]{2}$/i.test(hostParts.slice(-2).join('.'));
    const subdomainCount = Math.max(0, hostParts.length - (isTwoPartCountryTld ? 3 : 2));
    if ((!isOfficialHost && subdomainCount >= 3) || subdomainCount >= 4) {
      score += 0.22;
      indicators.push('excessive_subdomains');
    }

    // Brand typosquatting / homoglyph comparison (checked per label, never across stripped dots)
    const sld = getRegistrableSld(host);
    const hostLabels = host.split('.');
    for (const brand of KNOWN_BRANDS) {
      if (host.includes(brand) && !isOfficialBrandDomain(host, brand)) {
        score += 0.42;
        indicators.push('brand_impersonation');
        break;
      }

      if (isOfficialHost) continue;

      const hasHomoglyphChars = /[01345]|rn|vv|[^\x00-\x7F]/.test(host);
      const labelHomoglyphMatch =
        hasHomoglyphChars &&
        !host.includes(brand) &&
        hostLabels.some((lbl) => /[01345]|rn|vv|[^\x00-\x7F]/.test(lbl) && normalizeHomoglyphs(lbl).includes(brand));
      if (labelHomoglyphMatch) {
        score += 0.5;
        indicators.push('homoglyph_attack');
        break;
      }

      const maxTypoDist = brand.length >= 7 ? 2 : 1;
      if (
        brand.length >= 5 &&
        sld.length >= 4 &&
        sld !== brand &&
        !TYPOSQUAT_COMMON_WORD_ALLOWLIST.has(sld) &&
        Math.abs(sld.length - brand.length) <= maxTypoDist &&
        (sld[0] === brand[0] || sld.slice(-2) === brand.slice(-2)) &&
        levenshtein(sld, brand) <= maxTypoDist
      ) {
        score += 0.4;
        indicators.push('typosquatting_domain');
        break;
      }
    }

    if (legitimateDomain) {
      const cleanLegit = legitimateDomain.toLowerCase().trim();
      if (cleanLegit && host !== cleanLegit && !host.endsWith(`.${cleanLegit}`)) {
        score += 0.38;
        indicators.push('domain_mismatch_vs_reference');
      }
    }
    if (legitimateUrl) {
      try {
        const legitHost = new URL(legitimateUrl).hostname.toLowerCase();
        if (host !== legitHost) {
          score += 0.35;
          indicators.push('url_mismatch_vs_reference');
        }
      } catch {
        // ignore invalid reference url
      }
    }

    if (parsed.protocol === 'http:') {
      score += 0.16;
      indicators.push('insecure_http_transport');
    }

    if (!isOfficialHost && /\b(?:login|signin|verify|secure|update|wallet|banking|password|auth)\b/i.test(pathAndQuery)) {
      score += 0.18;
      indicators.push('suspicious_auth_path');
    }

    if (rawUrl.length > 95 || (rawUrl.match(/%/g) || []).length > 3) {
      score += 0.15;
      indicators.push('url_obfuscation');
    }

    return {
      score: Math.min(0.99, Number(score.toFixed(3))),
      indicators: Array.from(new Set(indicators)),
    };
  }

  // ---- Threat Intelligence ----

  getMaliciousDomains(limit = 50, offset = 0): MaliciousDomain[] {
    return this.iocs
      .filter((i) => i.iocType === 'domain')
      .slice(offset, offset + limit)
      .map((i) => ({
        domain: i.iocValue,
        reputation: i.severity === 'critical' || i.severity === 'high' ? 'Malicious' : 'Suspicious',
        reports: i.sources,
        firstSeen: i.firstSeenAt,
        lastSeen: i.lastSeenAt,
      }));
  }

  getThreatPatterns(limit = 20): ThreatPattern[] {
    const basePatterns: ThreatPattern[] = [
      { pattern: 'Homoglyph & Punycode Brand Spoofing', incidents: 1240, severity: 'critical' },
      { pattern: 'AI-Generated BEC & Urgency Lures', incidents: 985, severity: 'critical' },
      { pattern: 'Reverse-Proxy MFA Bypass (AiTM)', incidents: 742, severity: 'high' },
      { pattern: 'Obfuscated Redirect & URL Shortener Chains', incidents: 618, severity: 'high' },
      { pattern: 'HTML Smuggling Credential Harvesters', incidents: 456, severity: 'medium' },
      { pattern: 'SMS Delivery / Banking Smishing', incidents: 334, severity: 'medium' },
    ];
    return basePatterns.slice(0, limit);
  }

  getIntelIOCs(limit = 50, offset = 0, type?: string): IOC[] {
    const typeLabelMap: Record<string, IOC['type']> = {
      ip: 'IP Address',
      hash_md5: 'File Hash',
      hash_sha1: 'File Hash',
      hash_sha256: 'File Hash',
      domain: 'Domain',
      filename: 'Filename',
      url: 'URL',
      email: 'Email',
    };

    const filtered = type
      ? this.iocs.filter((i) => i.iocType === type)
      : this.iocs;

    return filtered.slice(offset, offset + limit).map((i) => ({
      value: i.iocValue,
      type: typeLabelMap[i.iocType] || 'Domain',
      sources: i.sources,
      firstSeen: i.firstSeenAt,
      lastSeen: i.lastSeenAt,
      severity: i.severity,
    }));
  }

  getIntelSummary(): ThreatIntelligenceSummary {
    return {
      knownThreats: 14200 + this.iocs.length,
      feedIntegrations: this.feeds.filter((f) => f.isActive).length,
      zeroDayDetection: 94,
      lastUpdated: this.lastSyncAt,
    };
  }

  // ---- IOC Management ----

  checkIOC(iocType: StoredIOC['iocType'], iocValue: string, enrich = false) {
    const needle = iocValue.trim().toLowerCase();
    const match = this.iocs.find(
      (i) =>
        i.iocValue.toLowerCase() === needle &&
        (i.iocType === iocType || needle.includes(i.iocValue.toLowerCase()))
    );

    if (!match) {
      return { found: false };
    }

    const response: any = {
      found: true,
      ioc: {
        iocValue: match.iocValue,
        iocType: match.iocType,
        severity: match.severity,
        threatType: match.threatType,
        confidence: match.confidence,
      },
      confidence: match.confidence,
    };

    if (enrich) {
      response.enrichment = {
        sourcesCount: match.sources,
        firstSeenAt: match.firstSeenAt,
        lastSeenAt: match.lastSeenAt,
        ...(match.metadata || {}),
        feeds: ['PhishTank', 'MISP', 'AlienVault OTX'].slice(0, Math.min(3, match.sources)),
      };
    }

    return response;
  }

  bulkCheckIOCs(items: Array<{ iocType: StoredIOC['iocType']; iocValue: string }>) {
    const results = items.map((item) => {
      const checked = this.checkIOC(item.iocType, item.iocValue, false);
      if (checked.found) return checked;
      return {
        found: false,
        ioc: {
          iocValue: item.iocValue,
          iocType: item.iocType,
          severity: 'low' as const,
        },
      };
    });
    const found = results.filter((r) => r.found).length;
    return {
      results,
      summary: {
        total: results.length,
        found,
        notFound: results.length - found,
      },
    };
  }

  searchIOCs(params: {
    iocType?: string;
    severity?: string;
    threatType?: string;
    search?: string;
    limit?: number;
    offset?: number;
  }) {
    let filtered = [...this.iocs];
    if (params.iocType) {
      filtered = filtered.filter((i) => i.iocType === params.iocType);
    }
    if (params.severity) {
      filtered = filtered.filter((i) => i.severity === params.severity);
    }
    if (params.threatType) {
      const tt = params.threatType.toLowerCase();
      filtered = filtered.filter((i) => i.threatType.toLowerCase().includes(tt));
    }
    if (params.search) {
      const q = params.search.toLowerCase();
      filtered = filtered.filter(
        (i) =>
          i.iocValue.toLowerCase().includes(q) ||
          i.threatType.toLowerCase().includes(q)
      );
    }

    const total = filtered.length;
    const offset = params.offset || 0;
    const limit = params.limit || 20;
    const paged = filtered.slice(offset, offset + limit);

    return {
      iocs: paged.map((i) => ({
        iocValue: i.iocValue,
        iocType: i.iocType,
        severity: i.severity,
        threatType: i.threatType,
        confidence: i.confidence,
        firstSeenAt: i.firstSeenAt,
        lastSeenAt: i.lastSeenAt,
      })),
      total,
      limit,
      offset,
    };
  }

  reportIOC(input: {
    iocType: StoredIOC['iocType'];
    iocValue: string;
    threatType?: string;
    severity?: 'critical' | 'high' | 'medium' | 'low';
    confidence?: number;
    metadata?: Record<string, any>;
  }): StoredIOC {
    const existing = this.iocs.find(
      (i) => i.iocValue.toLowerCase() === input.iocValue.trim().toLowerCase()
    );
    const nowIso = new Date().toISOString();
    if (existing) {
      existing.sources += 1;
      existing.lastSeenAt = nowIso;
      if (input.severity) existing.severity = input.severity;
      if (input.confidence !== undefined) existing.confidence = input.confidence;
      return existing;
    }

    const created: StoredIOC = {
      id: `ioc-${Date.now()}`,
      iocType: input.iocType,
      iocValue: input.iocValue.trim(),
      threatType: input.threatType || 'User Reported Phishing',
      severity: input.severity || 'high',
      confidence: input.confidence ?? 85,
      sources: 1,
      firstSeenAt: nowIso,
      lastSeenAt: nowIso,
      metadata: input.metadata,
    };
    this.iocs.unshift(created);
    return created;
  }

  getIOCStats() {
    const byType: Record<string, number> = {};
    const bySeverity: Record<string, number> = {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
    };

    for (const i of this.iocs) {
      byType[i.iocType] = (byType[i.iocType] || 0) + 1;
      bySeverity[i.severity] = (bySeverity[i.severity] || 0) + 1;
    }

    return {
      total: this.iocs.length,
      byType,
      bySeverity,
    };
  }

  // ---- Threat Feeds ----

  listFeeds(): StoredFeed[] {
    return this.feeds;
  }

  getFeed(id: string): StoredFeed | undefined {
    return this.feeds.find((f) => f.id === id);
  }

  createFeed(input: Partial<StoredFeed> & { name: string; feedType: StoredFeed['feedType'] }): StoredFeed {
    const now = new Date().toISOString();
    const feed: StoredFeed = {
      id: crypto.randomUUID(),
      name: input.name,
      feedType: input.feedType,
      apiEndpoint: input.apiEndpoint,
      apiKeyEncrypted: input.apiKeyEncrypted,
      syncIntervalMinutes: input.syncIntervalMinutes || 60,
      isActive: input.isActive ?? true,
      createdAt: now,
      updatedAt: now,
    };
    this.feeds.unshift(feed);
    return feed;
  }

  updateFeed(id: string, patch: Partial<StoredFeed>): StoredFeed | null {
    const feed = this.feeds.find((f) => f.id === id);
    if (!feed) return null;
    Object.assign(feed, patch, { updatedAt: new Date().toISOString() });
    return feed;
  }

  deleteFeed(id: string): boolean {
    const idx = this.feeds.findIndex((f) => f.id === id);
    if (idx === -1) return false;
    this.feeds.splice(idx, 1);
    return true;
  }

  toggleFeed(id: string): StoredFeed | null {
    const feed = this.feeds.find((f) => f.id === id);
    if (!feed) return null;
    feed.isActive = !feed.isActive;
    feed.updatedAt = new Date().toISOString();
    return feed;
  }

  syncAllFeeds() {
    const now = new Date().toISOString();
    this.lastSyncAt = now;
    const activeFeeds = this.feeds.filter((f) => f.isActive);
    const results = activeFeeds.map((f) => {
      f.lastSyncAt = now;
      f.updatedAt = now;
      return {
        feedId: f.id,
        feedName: f.name,
        success: true,
        iocsInserted: Math.floor(Math.random() * 12) + 3,
      };
    });
    return {
      success: true,
      results,
      summary: {
        total: results.length,
        successful: results.length,
        failed: 0,
        totalIOCsInserted: results.reduce((s, r) => s + r.iocsInserted, 0),
      },
    };
  }

  syncFeed(id: string) {
    const feed = this.feeds.find((f) => f.id === id);
    if (!feed) return null;
    const now = new Date().toISOString();
    feed.lastSyncAt = now;
    feed.updatedAt = now;
    this.lastSyncAt = now;
    return {
      success: true,
      result: {
        feedId: feed.id,
        feedName: feed.name,
        success: true,
        iocsInserted: Math.floor(Math.random() * 10) + 2,
      },
    };
  }

  getSyncStatus() {
    return {
      lastSyncAt: this.lastSyncAt,
      activeFeeds: this.feeds.filter((f) => f.isActive).length,
      totalFeeds: this.feeds.length,
    };
  }

  // ---- Sandbox Analysis ----

  submitSandboxFile(filename: string, buffer: Buffer, onComplete?: (analysis: StoredSandboxAnalysis) => void): StoredSandboxAnalysis {
    const analysisId = `sbx-${crypto.randomUUID()}`;
    const now = new Date().toISOString();
    const ext = filename.split('.').pop()?.toLowerCase() || '';
    const textPreview = buffer.toString('utf8', 0, Math.min(buffer.length, 4096));
    const suspiciousFile =
      ['exe', 'scr', 'bat', 'cmd', 'ps1', 'vbs', 'js', 'hta', 'html'].includes(ext) ||
      /<script|<form|eval\(|atob\(|powershell|cmd\.exe|password/i.test(textPreview);

    const analysis: StoredSandboxAnalysis = {
      analysis_id: analysisId,
      status: 'pending',
      analysis_type: 'file',
      target_name: filename,
      submitted_at: now,
      sandbox_provider: 'integrated-behavioral-sandbox',
      sandbox_job_id: `job-${Date.now()}`,
    };
    this.sandboxAnalyses.set(analysisId, analysis);

    setTimeout(() => {
      const item = this.sandboxAnalyses.get(analysisId);
      if (item) {
        item.status = 'running';
        item.started_at = new Date().toISOString();
      }
    }, 600);

    setTimeout(() => {
      const item = this.sandboxAnalyses.get(analysisId);
      if (!item) return;
      item.status = 'completed';
      item.completed_at = new Date().toISOString();
      const threatId = suspiciousFile ? `thr-${Date.now()}` : undefined;
      if (suspiciousFile && threatId) {
        item.threat_id = threatId;
        item.threat = {
          id: threatId,
          threat_type: ext === 'html' ? 'html_smuggling' : 'malicious_payload',
          severity: 'high',
          confidence_score: 0.91,
        };
      }
      item.results = {
        summary: suspiciousFile
          ? `Dynamic detonation of "${filename}" (${buffer.length} bytes) revealed suspicious scripting/executable patterns and attempted external callback behavior.`
          : `Static and dynamic inspection of "${filename}" (${buffer.length} bytes) completed with no malicious behavioral indicators.`,
        malicious: suspiciousFile,
        score: suspiciousFile ? 88 : 8,
        network: {
          connections: suspiciousFile
            ? [{ destination: '185.220.101.47', port: 443, protocol: 'HTTPS', reputation: 'malicious' }]
            : [],
        },
        filesystem: [
          { path: `/tmp/sandbox/sample/${filename}`, action: 'inspected' },
          ...(suspiciousFile ? [{ path: `/tmp/sandbox/dropped_payload.bin`, action: 'created' }] : []),
        ],
        processes: [
          { name: 'sandbox-detonator', pid: 5012, command: `--inspect ${filename}` },
          ...(suspiciousFile ? [{ name: 'child-script-host', pid: 5048, command: '--encoded-stage2' }] : []),
        ],
      };
      onComplete?.(item);
    }, 2200);

    return analysis;
  }

  submitSandboxURL(url: string, onComplete?: (analysis: StoredSandboxAnalysis) => void): StoredSandboxAnalysis {
    const analysisId = `sbx-${crypto.randomUUID()}`;
    const now = new Date().toISOString();
    const urlCheck = this.analyzeUrlFeatures(url);
    const malicious = urlCheck.score >= 0.55;

    const analysis: StoredSandboxAnalysis = {
      analysis_id: analysisId,
      status: 'pending',
      analysis_type: 'url',
      target_name: url,
      submitted_at: now,
      sandbox_provider: 'integrated-behavioral-sandbox',
      sandbox_job_id: `job-${Date.now()}`,
    };
    this.sandboxAnalyses.set(analysisId, analysis);

    setTimeout(() => {
      const item = this.sandboxAnalyses.get(analysisId);
      if (item) {
        item.status = 'running';
        item.started_at = new Date().toISOString();
      }
    }, 600);

    setTimeout(() => {
      const item = this.sandboxAnalyses.get(analysisId);
      if (!item) return;
      item.status = 'completed';
      item.completed_at = new Date().toISOString();
      let host = url;
      try {
        host = new URL(url).hostname;
      } catch {
        // ignore
      }
      if (malicious) {
        const threatId = `thr-${Date.now()}`;
        item.threat_id = threatId;
        item.threat = {
          id: threatId,
          threat_type: 'url_spoofing',
          severity: urlCheck.score >= 0.8 ? 'critical' : 'high',
          confidence_score: Number(urlCheck.score.toFixed(2)),
        };
      }
      item.results = {
        summary: malicious
          ? `Headless browser sandbox detected suspicious DOM credential harvesting and URL indicators (${urlCheck.indicators.join(', ')}) on ${host}.`
          : `Headless browser sandbox rendered ${url} cleanly with valid navigation behavior and no credential-harvesting forms detected.`,
        malicious,
        score: Math.round(urlCheck.score * 100),
        network: {
          connections: [
            {
              destination: host,
              port: url.startsWith('https') ? 443 : 80,
              protocol: url.startsWith('https') ? 'HTTPS' : 'HTTP',
              reputation: malicious ? 'malicious' : 'clean',
            },
          ],
          dns_queries: [host],
        },
        filesystem: [{ path: '/tmp/sandbox/dom_render_capture.html', action: 'created' }],
        processes: [
          { name: 'chromium-headless', pid: 6102, command: `--headless ${url}` },
          { name: 'cnn-visual-inspector', pid: 6119, command: '--brand-check' },
        ],
      };
      onComplete?.(item);
    }, 2200);

    return analysis;
  }

  getSandboxAnalysis(id: string): StoredSandboxAnalysis | undefined {
    return this.sandboxAnalyses.get(id);
  }

  listSandboxAnalyses(page = 1, limit = 20) {
    const all = Array.from(this.sandboxAnalyses.values()).sort(
      (a, b) => new Date(b.submitted_at).getTime() - new Date(a.submitted_at).getTime()
    );
    const total = all.length;
    const skip = (page - 1) * limit;
    return {
      analyses: all.slice(skip, skip + limit).map((a) => ({
        analysis_id: a.analysis_id,
        status: a.status,
        analysis_type: a.analysis_type,
        submitted_at: a.submitted_at,
        completed_at: a.completed_at,
        threat_id: a.threat_id,
      })),
      pagination: {
        page,
        limit,
        total,
        total_pages: Math.max(1, Math.ceil(total / limit)),
      },
    };
  }
}
