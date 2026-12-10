import { useEffect, useState } from 'react'
import { FlaskConical } from 'lucide-react'
import { p2pnasApi } from './api'

/**
 * Demo mode, as reported by the p2pnas server (`GET /p2pnas/status`, field
 * `demo`). The server is the source of truth: the core hands it
 * `KUBUNO_DEMO_MODE` when the whole instance is a public demo. This node then
 * never contacts another machine, so peers and peer-based actions are disabled.
 */
export function useP2pnasDemo(): boolean {
  const [demo, setDemo] = useState(false)
  useEffect(() => {
    let alive = true
    void p2pnasApi.status().then(s => { if (alive) setDemo(s.demo === true) }).catch(() => {})
    return () => { alive = false }
  }, [])
  return demo
}

/** Short explanation shown where a connection to another machine would be offered. */
export function DemoNotice({ children }: { children: React.ReactNode }) {
  return (
    <div className="mb-3 flex items-start gap-2 rounded-lg border border-primary/30 bg-primary/5 px-3 py-2 text-sm text-text-secondary">
      <FlaskConical className="mt-0.5 h-4 w-4 flex-shrink-0 text-primary" />
      <p className="text-xs leading-relaxed">{children}</p>
    </div>
  )
}
