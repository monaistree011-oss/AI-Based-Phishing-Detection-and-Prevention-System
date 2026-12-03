import axios, { AxiosInstance, AxiosError, AxiosRequestConfig } from 'axios';
import { ApiError } from './types/api';

const DEFAULT_API_URL =
  process.env.NEXT_PUBLIC_API_URL ||
  (typeof window !== 'undefined' ? window.location.origin : 'http://localhost:3000');

function isLocalhostUrl(url: string): boolean {
  try {
    const parsed = new URL(url);
    return parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1';
  } catch {
    return false;
  }
}

function isValidHttpUrl(url: string): boolean {
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

export function getSameOriginApiUrl(): string {
  if (typeof window !== 'undefined' && window.location?.origin) {
    return window.location.origin;
  }
  return DEFAULT_API_URL;
}

export function getApiBaseUrl(): string {
  if (typeof window !== 'undefined') {
    const stored = localStorage.getItem('api_url')?.trim();
    if (stored) {
      const browserIsLocalhost =
        window.location.hostname === 'localhost' || window.location.hostname === '127.0.0.1';
      let isStalePreviewHost = false;
      try {
        const parsedStored = new URL(stored);
        isStalePreviewHost =
          parsedStored.hostname.endsWith('.run.app') &&
          parsedStored.origin !== window.location.origin;
      } catch {
        isStalePreviewHost = true;
      }
      if (!isValidHttpUrl(stored) || (!browserIsLocalhost && isLocalhostUrl(stored)) || isStalePreviewHost) {
        localStorage.removeItem('api_url');
      } else {
        return stored;
      }
    }
    return window.location.origin;
  }
  return DEFAULT_API_URL;
}

interface RetriableAxiosRequestConfig extends AxiosRequestConfig {
  _networkRetryCount?: number;
  _forceSameOrigin?: boolean;
}

// Create axios instance - baseURL set per-request via interceptor for runtime override
const apiClient: AxiosInstance = axios.create({
  baseURL: DEFAULT_API_URL,
  timeout: 30000,
  headers: {
    'Content-Type': 'application/json',
  },
});

// Request interceptor - Add auth token and runtime API URL override
apiClient.interceptors.request.use(
  (config) => {
    const reqConfig = config as RetriableAxiosRequestConfig;
    config.baseURL = reqConfig._forceSameOrigin ? getSameOriginApiUrl() : getApiBaseUrl();
    if (typeof FormData !== 'undefined' && config.data instanceof FormData && config.headers) {
      delete config.headers['Content-Type'];
    }
    const apiKey = typeof window !== 'undefined' ? localStorage.getItem('api_key') : null;
    if (apiKey) {
      config.headers['X-API-Key'] = apiKey;
    }
    return config;
  },
  (error) => {
    return Promise.reject(error);
  }
);

// Response interceptor - Auto-retry transient network drops & handle errors globally
apiClient.interceptors.response.use(
  (response) => {
    return response;
  },
  async (error: AxiosError) => {
    const originalConfig = (error.config || {}) as RetriableAxiosRequestConfig;
    const retryCount = originalConfig._networkRetryCount || 0;
    const isNetworkFailure = !error.response && error.code !== 'ERR_CANCELED';

    if (isNetworkFailure && retryCount < 4 && originalConfig.url) {
      const nextRetryCount = retryCount + 1;
      const delayMs = nextRetryCount * 500;
      await new Promise((resolve) => setTimeout(resolve, delayMs));
      const retryConfig: RetriableAxiosRequestConfig = {
        ...originalConfig,
        _networkRetryCount: nextRetryCount,
        _forceSameOrigin: true,
        baseURL: getSameOriginApiUrl(),
      };
      return apiClient.request(retryConfig);
    }

    const apiError: ApiError = {
      error: 'Request failed',
      message: error.message,
      statusCode: error.response?.status,
      details: error.response?.data,
    };

    if (error.response) {
      const data = (error.response.data || {}) as any;
      apiError.error = data.error || 'Server error';
      apiError.message = data.message || data.error || error.message;
      apiError.details = data.details || data;

      if (error.response.status === 401) {
        apiError.error = 'Authentication required';
        apiError.message = 'API key is missing or invalid. Please configure your API key.';
      }

      if (error.response.status === 403 && !data.error) {
        apiError.error = 'Access forbidden';
        apiError.message = 'You do not have permission to access this resource.';
      }

      if (error.response.status === 404 && !data.error) {
        apiError.error = 'Resource not found';
        apiError.message = 'The requested resource was not found.';
      }

      if (error.response.status >= 500 && !data.error && !data.message) {
        apiError.error = 'Server error';
        apiError.message = 'The server encountered an error. Please try again later.';
      }
    } else if (error.request) {
      apiError.error = 'Network error';
      apiError.message =
        'Unable to reach server. Please check your connection and ensure the API is running.';
    }

    return Promise.reject(apiError);
  }
);

// Generic API request function
export async function apiRequest<T>(
  config: AxiosRequestConfig
): Promise<T> {
  return (await apiClient.request<T>(config)).data;
}

// GET request helper
export async function apiGet<T>(url: string, config?: AxiosRequestConfig): Promise<T> {
  return apiRequest<T>({ ...config, method: 'GET', url });
}

// POST request helper
export async function apiPost<T>(url: string, data?: any, config?: AxiosRequestConfig): Promise<T> {
  return apiRequest<T>({ ...config, method: 'POST', url, data });
}

// PUT request helper
export async function apiPut<T>(url: string, data?: any, config?: AxiosRequestConfig): Promise<T> {
  return apiRequest<T>({ ...config, method: 'PUT', url, data });
}

// DELETE request helper
export async function apiDelete<T>(url: string, config?: AxiosRequestConfig): Promise<T> {
  return apiRequest<T>({ ...config, method: 'DELETE', url });
}

export default apiClient;
