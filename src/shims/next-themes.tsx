import * as React from 'react';

export interface ThemeProviderProps {
  children?: React.ReactNode;
  attribute?: string | string[];
  defaultTheme?: string;
  enableSystem?: boolean;
  enableColorScheme?: boolean;
  disableTransitionOnChange?: boolean;
  storageKey?: string;
  themes?: string[];
  forcedTheme?: string;
  value?: Record<string, string>;
  nonce?: string;
}

export interface UseThemeProps {
  themes: string[];
  forcedTheme?: string;
  setTheme: React.Dispatch<React.SetStateAction<string>>;
  theme?: string;
  resolvedTheme?: string;
  systemTheme?: 'dark' | 'light';
}

const COLOR_SCHEMES = ['light', 'dark'] as const;
const MEDIA_QUERY = '(prefers-color-scheme: dark)';
const DEFAULT_THEMES = ['light', 'dark'];

const ThemeContext = React.createContext<UseThemeProps | undefined>(undefined);

function getSystemTheme(): 'dark' | 'light' {
  if (typeof window === 'undefined') return 'light';
  return window.matchMedia(MEDIA_QUERY).matches ? 'dark' : 'light';
}

function getStoredTheme(storageKey: string, fallback: string): string {
  if (typeof window === 'undefined') return fallback;
  try {
    return window.localStorage.getItem(storageKey) || fallback;
  } catch {
    return fallback;
  }
}

export function useTheme(): UseThemeProps {
  const ctx = React.useContext(ThemeContext);
  if (!ctx) {
    return {
      themes: DEFAULT_THEMES,
      setTheme: () => {},
      theme: 'light',
      resolvedTheme: 'light',
      systemTheme: 'light',
    };
  }
  return ctx;
}

export function ThemeProvider({
  forcedTheme,
  disableTransitionOnChange = false,
  enableSystem = true,
  enableColorScheme = true,
  storageKey = 'theme',
  themes = DEFAULT_THEMES,
  defaultTheme = enableSystem ? 'system' : 'light',
  attribute = 'data-theme',
  value,
  children,
}: ThemeProviderProps) {
  const existing = React.useContext(ThemeContext);
  if (existing) {
    return <>{children}</>;
  }

  return (
    <ThemeProviderInner
      forcedTheme={forcedTheme}
      disableTransitionOnChange={disableTransitionOnChange}
      enableSystem={enableSystem}
      enableColorScheme={enableColorScheme}
      storageKey={storageKey}
      themes={themes}
      defaultTheme={defaultTheme}
      attribute={attribute}
      value={value}
    >
      {children}
    </ThemeProviderInner>
  );
}

function ThemeProviderInner({
  forcedTheme,
  disableTransitionOnChange,
  enableSystem,
  enableColorScheme,
  storageKey = 'theme',
  themes = DEFAULT_THEMES,
  defaultTheme = 'light',
  attribute = 'data-theme',
  value,
  children,
}: ThemeProviderProps) {
  const [theme, setThemeState] = React.useState<string>(() =>
    getStoredTheme(storageKey, defaultTheme)
  );
  const [systemTheme, setSystemTheme] = React.useState<'dark' | 'light'>(() =>
    getSystemTheme()
  );

  const applyTheme = React.useCallback(
    (nextTheme: string) => {
      if (typeof document === 'undefined') return;
      let resolved = nextTheme;
      if (resolved === 'system' && enableSystem) {
        resolved = getSystemTheme();
      }
      const mapped = value ? value[resolved] || resolved : resolved;
      const root = document.documentElement;
      const themeValues = value ? Object.values(value) : themes;

      let cleanupStyle: HTMLStyleElement | null = null;
      if (disableTransitionOnChange) {
        cleanupStyle = document.createElement('style');
        cleanupStyle.appendChild(
          document.createTextNode(
            '*,*::before,*::after{-webkit-transition:none!important;-moz-transition:none!important;-o-transition:none!important;-ms-transition:none!important;transition:none!important}'
          )
        );
        document.head.appendChild(cleanupStyle);
      }

      const attrs = Array.isArray(attribute) ? attribute : [attribute];
      attrs.forEach((attr) => {
        if (attr === 'class') {
          root.classList.remove(...themeValues);
          if (mapped) root.classList.add(mapped);
        } else if (attr.startsWith('data-')) {
          if (mapped) root.setAttribute(attr, mapped);
          else root.removeAttribute(attr);
        }
      });

      if (enableColorScheme) {
        const scheme = COLOR_SCHEMES.includes(resolved as 'light' | 'dark')
          ? resolved
          : COLOR_SCHEMES.includes(defaultTheme as 'light' | 'dark')
            ? defaultTheme
            : 'light';
        root.style.colorScheme = scheme;
      }

      if (cleanupStyle) {
        void window.getComputedStyle(document.body).opacity;
        window.setTimeout(() => {
          cleanupStyle?.remove();
        }, 1);
      }
    },
    [attribute, defaultTheme, disableTransitionOnChange, enableColorScheme, enableSystem, themes, value]
  );

  const setTheme = React.useCallback(
    (next: React.SetStateAction<string>) => {
      setThemeState((prev) => {
        const computed = typeof next === 'function' ? next(prev) : next;
        try {
          window.localStorage.setItem(storageKey, computed);
        } catch {
          // ignore storage quota/privacy restrictions
        }
        return computed;
      });
    },
    [storageKey]
  );

  React.useEffect(() => {
    const media = window.matchMedia(MEDIA_QUERY);
    const onMediaChange = () => {
      const nextSys = getSystemTheme();
      setSystemTheme(nextSys);
      if (theme === 'system' && enableSystem && !forcedTheme) {
        applyTheme('system');
      }
    };
    media.addEventListener('change', onMediaChange);
    return () => media.removeEventListener('change', onMediaChange);
  }, [applyTheme, enableSystem, forcedTheme, theme]);

  React.useEffect(() => {
    const onStorage = (e: StorageEvent) => {
      if (e.key === storageKey) {
        setThemeState(e.newValue || defaultTheme);
      }
    };
    window.addEventListener('storage', onStorage);
    return () => window.removeEventListener('storage', onStorage);
  }, [defaultTheme, storageKey]);

  React.useEffect(() => {
    applyTheme(forcedTheme ?? theme);
  }, [applyTheme, forcedTheme, theme]);

  const contextValue = React.useMemo<UseThemeProps>(
    () => ({
      theme,
      setTheme,
      forcedTheme,
      resolvedTheme: theme === 'system' ? systemTheme : theme,
      themes: enableSystem ? [...themes, 'system'] : themes,
      systemTheme: enableSystem ? systemTheme : undefined,
    }),
    [enableSystem, forcedTheme, setTheme, systemTheme, theme, themes]
  );

  return <ThemeContext.Provider value={contextValue}>{children}</ThemeContext.Provider>;
}
