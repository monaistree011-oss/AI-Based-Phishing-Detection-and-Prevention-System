import { useState, useEffect, Suspense } from 'react';
import { Shield, Database, FlaskConical, Rss, Plus, Settings as SettingsIcon, BookOpen } from 'lucide-react';
import Link from 'next/link';
import { usePathname, useSearchParams } from 'next/navigation';
import { ThemeProvider } from '@/components/theme-provider';
import { Toaster } from '@/components/ui/toaster';
import Header from '@/components/header';
import Navigation from '@/components/navigation';
import { ApiKeyBanner } from '@/components/api-key-banner';
import ThreatDashboard from '@/components/threat-dashboard';
import RealtimeMonitor from '@/components/realtime-monitor';
import ThreatIntelligence from '@/components/threat-intelligence';
import { MultimodalAnalyzer } from '@/components/detection/multimodal-analyzer';
import { MultimodalResults } from '@/components/detection/multimodal-results';
import { ApiDocs } from '@/components/docs/api-docs';
import { analyzeMultimodal, getMultimodalProviders } from '@/lib/api/detection';
import type {
  MultimodalAnalyzeResult,
  MultimodalMode,
  MultimodalProviderId,
  MultimodalProviderInfo,
} from '@/lib/types/api';
import { SandboxSubmit } from '@/components/sandbox/sandbox-submit';
import { AnalysisStatus } from '@/components/sandbox/analysis-status';
import { SandboxResults } from '@/components/sandbox/sandbox-results';
import { SandboxList } from '@/components/sandbox/sandbox-list';
import { IOCChecker } from '@/components/ioc/ioc-checker';
import { IOCBulkChecker } from '@/components/ioc/ioc-bulk-checker';
import { IOCSearch } from '@/components/ioc/ioc-search';
import { IOCReporter } from '@/components/ioc/ioc-reporter';
import { IOCStats } from '@/components/ioc/ioc-stats';
import { FeedList } from '@/components/feeds/feed-list';
import { FeedForm } from '@/components/feeds/feed-form';
import { FeedStatus } from '@/components/feeds/feed-status';
import { ApiSettings } from '@/components/settings/api-settings';
import { ThemeSettings } from '@/components/settings/theme-settings';
import { NotificationSettings } from '@/components/settings/notification-settings';
import { DisplaySettings } from '@/components/settings/display-settings';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Button } from '@/components/ui/button';
import { Spinner } from '@/components/ui/loading';
import { SandboxAnalysis } from '@/lib/api/sandbox';
import { ThreatFeed } from '@/lib/api/feeds';

const TAB_ALIASES: Record<string, MultimodalMode> = {
  text: 'text',
  sms: 'sms',
  email: 'emails',
  emails: 'emails',
  url: 'urls',
  urls: 'urls',
  script: 'script',
  image: 'images',
  images: 'images',
  chat: 'chat',
};

function DetectionContent() {
  const searchParams = useSearchParams();
  const [mode, setMode] = useState<MultimodalMode>('emails');
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<MultimodalAnalyzeResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [clearSignal, setClearSignal] = useState(0);
  const [providers, setProviders] = useState<MultimodalProviderInfo[]>([]);
  const [selectedProvider, setSelectedProvider] = useState<MultimodalProviderId>('gemini');
  const [selectedModel, setSelectedModel] = useState<string>('gemini-4-hydrogen');
  const [lastRequest, setLastRequest] = useState<{
    mode: MultimodalMode;
    query: string;
    file: File | null;
    provider: MultimodalProviderId;
    model: string;
  } | null>(null);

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
        // Ignore silent discovery failures; default Gemini provider stays active
      });
  }, []);

  useEffect(() => {
    const rawTab = searchParams?.get('tab')?.toLowerCase();
    if (rawTab && TAB_ALIASES[rawTab]) {
      setMode(TAB_ALIASES[rawTab]);
    }
  }, [searchParams]);

  const handleRun = async (
    runMode: MultimodalMode,
    query: string,
    file: File | null,
    overrideProvider?: MultimodalProviderId,
    overrideModel?: string
  ) => {
    const activeProvider = overrideProvider || selectedProvider;
    const activeModel = overrideModel || selectedModel;
    setLastRequest({ mode: runMode, query, file, provider: activeProvider, model: activeModel });
    setLoading(true);
    setError(null);
    setResult(null);
    try {
      const response = await analyzeMultimodal({
        mode: runMode,
        query,
        file,
        provider: activeProvider,
        model: activeModel,
      });
      setResult(response);
    } catch (err: any) {
      const message =
        err?.details?.error ||
        err?.details?.message ||
        err?.response?.data?.error ||
        err?.message ||
        err?.error ||
        'Multimodal analysis request failed';
      setError(message);
    } finally {
      setLoading(false);
    }
  };

  const handleRetry = () => {
    if (lastRequest && !loading) {
      handleRun(
        lastRequest.mode,
        lastRequest.query,
        lastRequest.file,
        lastRequest.provider,
        lastRequest.model
      );
    }
  };

  const handleClear = () => {
    setResult(null);
    setError(null);
    setLastRequest(null);
    setClearSignal((n) => n + 1);
  };

  return (
    <div className="p-6 space-y-6 max-w-5xl mx-auto">
      <ApiKeyBanner />
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div className="flex items-center gap-3">
          <Shield className="w-8 h-8 text-primary shrink-0" />
          <div>
            <h1 className="text-3xl font-bold text-foreground">Multimodal Threat Detection</h1>
            <p className="text-muted-foreground mt-1">
              Analyze suspicious messages, links, and screenshots using multimodal deep learning and AI reasoning to verify threats in real time
            </p>
          </div>
        </div>
        <Link
          href="/docs"
          className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg border border-border bg-card hover:bg-muted text-xs font-medium text-foreground transition-colors whitespace-nowrap shrink-0 self-start sm:self-center"
        >
          <BookOpen className="w-4 h-4 text-[#E83C00]" />
          <span>API Docs</span>
        </Link>
      </div>

      <MultimodalAnalyzer
        mode={mode}
        setMode={setMode}
        loading={loading}
        onRun={(runMode, query, file) => handleRun(runMode, query, file)}
        clearSignal={clearSignal}
        providers={providers}
        selectedProvider={selectedProvider}
        selectedModel={selectedModel}
        onSelectEngine={(provider, model) => {
          setSelectedProvider(provider);
          setSelectedModel(model);
        }}
      />

      <MultimodalResults
        data={result}
        error={error}
        loading={loading}
        mode={mode}
        onClear={handleClear}
        onRetry={lastRequest ? handleRetry : undefined}
      />
    </div>
  );
}

function IOCSContent() {
  const searchParams = useSearchParams();
  const [activeTab, setActiveTab] = useState('check');

  useEffect(() => {
    const tab = searchParams?.get('tab');
    if (tab && ['check', 'bulk', 'search', 'report'].includes(tab)) {
      setActiveTab(tab);
    }
  }, [searchParams]);

  return (
    <div className="p-6 space-y-6">
      <ApiKeyBanner />
      <div>
        <div className="flex items-center gap-3">
          <Database className="w-8 h-8 text-primary" />
          <div>
            <h1 className="text-3xl font-bold text-foreground">IOC Management</h1>
            <p className="text-muted-foreground mt-1">
              Check, search, and report Indicators of Compromise
            </p>
          </div>
        </div>
      </div>

      <IOCStats />

      <Tabs value={activeTab} onValueChange={setActiveTab} className="w-full">
        <TabsList className="grid w-full grid-cols-4">
          <TabsTrigger value="check">Check</TabsTrigger>
          <TabsTrigger value="bulk">Bulk Check</TabsTrigger>
          <TabsTrigger value="search">Search</TabsTrigger>
          <TabsTrigger value="report">Report</TabsTrigger>
        </TabsList>
        <TabsContent value="check" className="mt-6">
          <IOCChecker />
        </TabsContent>
        <TabsContent value="bulk" className="mt-6">
          <IOCBulkChecker />
        </TabsContent>
        <TabsContent value="search" className="mt-6">
          <IOCSearch />
        </TabsContent>
        <TabsContent value="report" className="mt-6">
          <IOCReporter />
        </TabsContent>
      </Tabs>
    </div>
  );
}

function SandboxPageContent() {
  const [selectedAnalysisId, setSelectedAnalysisId] = useState<string | null>(null);
  const [completedAnalysis, setCompletedAnalysis] = useState<SandboxAnalysis | null>(null);

  const handleSelectAnalysis = (id: string) => {
    setCompletedAnalysis(null);
    setSelectedAnalysisId(id);
  };

  const handleAnalysisNotFound = () => {
    setSelectedAnalysisId(null);
    setCompletedAnalysis(null);
  };

  return (
    <div className="p-6 space-y-6">
      <div>
        <div className="flex items-center gap-3">
          <FlaskConical className="w-8 h-8 text-primary" />
          <div>
            <h1 className="text-3xl font-bold text-foreground">Sandbox Analysis</h1>
            <p className="text-muted-foreground mt-1">
              Dynamic behavioral analysis of files and URLs
            </p>
          </div>
        </div>
      </div>

      <Tabs defaultValue="submit" className="w-full">
        <TabsList>
          <TabsTrigger value="submit">Submit</TabsTrigger>
          <TabsTrigger value="status">Status</TabsTrigger>
          <TabsTrigger value="history">History</TabsTrigger>
        </TabsList>
        <TabsContent value="submit" className="space-y-6">
          <SandboxSubmit onSubmissionSuccess={handleSelectAnalysis} />
          {selectedAnalysisId && (
            <AnalysisStatus
              analysisId={selectedAnalysisId}
              onComplete={setCompletedAnalysis}
              onNotFound={handleAnalysisNotFound}
            />
          )}
          {completedAnalysis && <SandboxResults analysis={completedAnalysis} />}
        </TabsContent>
        <TabsContent value="status" className="space-y-6">
          {selectedAnalysisId ? (
            <>
              <AnalysisStatus
                analysisId={selectedAnalysisId}
                onComplete={setCompletedAnalysis}
                onNotFound={handleAnalysisNotFound}
              />
              {completedAnalysis && <SandboxResults analysis={completedAnalysis} />}
            </>
          ) : (
            <div className="text-center py-12">
              <p className="text-muted-foreground">
                No active analysis. Submit a file or URL to get started.
              </p>
            </div>
          )}
        </TabsContent>
        <TabsContent value="history" className="space-y-6">
          <SandboxList onSelectAnalysis={handleSelectAnalysis} />
        </TabsContent>
      </Tabs>
    </div>
  );
}

function FeedsPageContent() {
  const [showForm, setShowForm] = useState(false);
  const [editingFeed, setEditingFeed] = useState<ThreatFeed | null>(null);
  const [refreshKey, setRefreshKey] = useState(0);

  const handleEdit = (feed: ThreatFeed) => {
    setEditingFeed(feed);
    setShowForm(true);
  };

  const handleFormSuccess = () => {
    setShowForm(false);
    setEditingFeed(null);
    setRefreshKey((k) => k + 1);
  };

  const handleCancel = () => {
    setShowForm(false);
    setEditingFeed(null);
  };

  return (
    <div className="p-6 space-y-6">
      <ApiKeyBanner />
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-3">
          <Rss className="w-8 h-8 text-primary" />
          <div>
            <h1 className="text-3xl font-bold text-foreground">Threat Feeds</h1>
            <p className="text-muted-foreground mt-1">
              Manage threat intelligence feed integrations
            </p>
          </div>
        </div>
        {!showForm && (
          <Button onClick={() => setShowForm(true)}>
            <Plus className="mr-2 h-4 w-4" />
            Add Feed
          </Button>
        )}
      </div>

      <FeedStatus />

      {showForm ? (
        <FeedForm
          feed={editingFeed}
          onSuccess={handleFormSuccess}
          onCancel={handleCancel}
        />
      ) : (
        <FeedList
          key={refreshKey}
          onEdit={handleEdit}
          onRefresh={() => setRefreshKey((k) => k + 1)}
        />
      )}
    </div>
  );
}

function SettingsPageContent() {
  return (
    <div className="p-6 space-y-6">
      <div>
        <div className="flex items-center gap-3">
          <SettingsIcon className="w-8 h-8 text-primary" />
          <div>
            <h1 className="text-3xl font-bold text-foreground">Settings</h1>
            <p className="text-muted-foreground mt-1">
              Manage your application preferences and configuration
            </p>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <ApiSettings />
        <ThemeSettings />
        <NotificationSettings />
        <DisplaySettings />
      </div>
    </div>
  );
}

function PageContent() {
  const pathname = usePathname();

  if (pathname.startsWith('/detection')) {
    return (
      <Suspense
        fallback={
          <div className="flex items-center justify-center h-full">
            <Spinner />
          </div>
        }
      >
        <DetectionContent />
      </Suspense>
    );
  }

  if (pathname.startsWith('/monitoring')) {
    return (
      <>
        <div className="px-6 pt-6">
          <ApiKeyBanner />
        </div>
        <RealtimeMonitor />
      </>
    );
  }

  if (pathname.startsWith('/intelligence')) {
    return (
      <>
        <div className="px-6 pt-6">
          <ApiKeyBanner />
        </div>
        <ThreatIntelligence />
      </>
    );
  }

  if (pathname.startsWith('/sandbox')) {
    return <SandboxPageContent />;
  }

  if (pathname.startsWith('/iocs')) {
    return (
      <Suspense
        fallback={
          <div className="flex items-center justify-center h-full">
            <Spinner />
          </div>
        }
      >
        <IOCSContent />
      </Suspense>
    );
  }

  if (pathname.startsWith('/feeds')) {
    return <FeedsPageContent />;
  }

  if (pathname.startsWith('/docs')) {
    return <ApiDocs />;
  }

  if (pathname.startsWith('/settings')) {
    return <SettingsPageContent />;
  }

  return (
    <>
      <div className="px-6 pt-6">
        <ApiKeyBanner />
      </div>
      <ThreatDashboard />
    </>
  );
}

export default function App() {
  return (
    <ThemeProvider
      attribute="class"
      defaultTheme="light"
      enableSystem
      disableTransitionOnChange={false}
    >
      <div className="flex h-screen bg-background text-foreground overflow-hidden">
        <Navigation />
        <main className="flex-1 flex flex-col overflow-hidden">
          <Header />
          <div className="flex-1 overflow-y-auto">
            <PageContent />
          </div>
        </main>
      </div>
      <Toaster />
    </ThemeProvider>
  );
}
