import { lazy, StrictMode, Suspense } from 'react'
import { createRoot } from 'react-dom/client'
import './index.css'
import { ErrorBoundary } from './components/ErrorBoundary'

const isDashboard = window.location.pathname.replace(/\/$/, '') === '/dashboard'
const Page = isDashboard ? lazy(() => import('./App')) : lazy(() => import('./pages/LandingPage'))

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <ErrorBoundary>
      <Suspense fallback={<p className="muted p-6" role="status">Loading Sentinel AI…</p>}>
        <Page />
      </Suspense>
    </ErrorBoundary>
  </StrictMode>,
)
