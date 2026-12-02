import { useState, useEffect, useCallback, useMemo } from 'react';

const NAV_EVENT = 'phishguard:navigate';

export function navigateTo(href: string) {
  if (typeof window === 'undefined') return;
  const target = new URL(href, window.location.origin);
  const nextUrl = `${target.pathname}${target.search}${target.hash}`;
  window.history.pushState({}, '', nextUrl);
  window.dispatchEvent(new Event(NAV_EVENT));
}

function useLocationSnapshot() {
  const [loc, setLoc] = useState(() => ({
    pathname: typeof window !== 'undefined' ? window.location.pathname : '/',
    search: typeof window !== 'undefined' ? window.location.search : '',
  }));

  useEffect(() => {
    const update = () => {
      setLoc({
        pathname: window.location.pathname,
        search: window.location.search,
      });
    };
    window.addEventListener('popstate', update);
    window.addEventListener(NAV_EVENT, update);
    return () => {
      window.removeEventListener('popstate', update);
      window.removeEventListener(NAV_EVENT, update);
    };
  }, []);

  return loc;
}

export function usePathname(): string {
  return useLocationSnapshot().pathname;
}

export function useSearchParams(): URLSearchParams {
  const { search } = useLocationSnapshot();
  return useMemo(() => new URLSearchParams(search), [search]);
}

export function useRouter() {
  const push = useCallback((href: string) => {
    navigateTo(href);
  }, []);

  const replace = useCallback((href: string) => {
    if (typeof window === 'undefined') return;
    const target = new URL(href, window.location.origin);
    const nextUrl = `${target.pathname}${target.search}${target.hash}`;
    window.history.replaceState({}, '', nextUrl);
    window.dispatchEvent(new Event(NAV_EVENT));
  }, []);

  const back = useCallback(() => {
    if (typeof window !== 'undefined') window.history.back();
  }, []);

  const refresh = useCallback(() => {
    window.dispatchEvent(new Event(NAV_EVENT));
  }, []);

  return useMemo(() => ({ push, replace, back, refresh }), [push, replace, back, refresh]);
}
