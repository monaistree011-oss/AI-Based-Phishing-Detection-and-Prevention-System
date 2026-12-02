'use client'

import { useState } from 'react'
import { Bell, User, Search } from 'lucide-react'
import { useRouter } from 'next/navigation'
import { Input } from '@/components/ui/input'
import { ThemeToggle } from '@/components/ui/theme-toggle'

export default function Header() {
  const router = useRouter()
  const [query, setQuery] = useState('')

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    router.push('/iocs?tab=search')
  }

  return (
    <header className="h-16 bg-card border-b border-border flex items-center justify-between px-6 gap-4">
      <form onSubmit={handleSearchSubmit} className="flex-1 max-w-md">
        <div className="relative">
          <Search className="absolute left-3 top-1/2 transform -translate-y-1/2 w-4 h-4 text-muted-foreground" />
          <Input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search threats, domains, IPs..."
            className="pl-10 bg-muted border-border text-foreground placeholder:text-muted-foreground"
          />
        </div>
      </form>

      <div className="flex items-center gap-2">
        <ThemeToggle />
        
        <button
          type="button"
          onClick={() => router.push('/monitoring')}
          title="Real-time Threat Alerts"
          className="relative p-2 text-muted-foreground hover:text-foreground transition-colors"
        >
          <Bell className="w-5 h-5" />
          <span className="absolute top-1 right-1 w-2 h-2 bg-accent rounded-full animate-pulse" />
        </button>

        <div className="h-8 w-px bg-border" />

        <button
          type="button"
          onClick={() => router.push('/settings')}
          className="flex items-center gap-2 px-3 py-2 rounded-lg hover:bg-muted transition-colors"
        >
          <div className="w-6 h-6 bg-gradient-to-br from-primary to-accent rounded-full flex items-center justify-center">
            <User className="w-3 h-3 text-primary-foreground" />
          </div>
          <span className="text-sm font-medium hidden sm:inline">Admin</span>
        </button>
      </div>
    </header>
  )
}
