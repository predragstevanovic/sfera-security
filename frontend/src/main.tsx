import { StrictMode, lazy, Suspense, type ReactNode } from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import './index.css'
import { AuthProvider, useAuth } from './lib/auth'
import { ApiError } from './lib/api'
import { PageLoader, ToastProvider } from './components/ui'
import AppShell from './layout/AppShell'
import LoginPage from './pages/Login'

const Dashboard = lazy(() => import('./pages/Dashboard'))
const Systems = lazy(() => import('./pages/Systems'))
const SystemDetail = lazy(() => import('./pages/SystemDetail'))
const Findings = lazy(() => import('./pages/Findings'))
const Scans = lazy(() => import('./pages/Scans'))
const SettingsPage = lazy(() => import('./pages/Settings'))
const Campaigns = lazy(() => import('./pages/Campaigns'))

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 15_000,
      refetchOnWindowFocus: false,
      retry: (count, err) => !(err instanceof ApiError && err.status >= 400 && err.status < 500) && count < 2,
    },
  },
})

function RequireAuth({ children }: { children: ReactNode }) {
  const { session } = useAuth()
  return session ? <>{children}</> : <Navigate to="/login" replace />
}

function LoginRoute() {
  const { session } = useAuth()
  // During the organization picker the session already exists, so only redirect on a fresh visit.
  return session && !sessionStorage.getItem('sfera.picking') ? <Navigate to="/" replace /> : <LoginPage />
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}>
      <ToastProvider>
        <AuthProvider>
          <BrowserRouter>
            <Suspense fallback={<PageLoader />}>
              <Routes>
                <Route path="/login" element={<LoginRoute />} />
                <Route element={<RequireAuth><AppShell /></RequireAuth>}>
                  <Route index element={<Dashboard />} />
                  <Route path="systems" element={<Systems />} />
                  <Route path="systems/:id" element={<SystemDetail />} />
                  <Route path="findings" element={<Findings />} />
                  <Route path="scans" element={<Scans />} />
                  <Route path="campaigns" element={<Campaigns />} />
                  <Route path="settings" element={<SettingsPage />} />
                </Route>
                <Route path="*" element={<Navigate to="/" replace />} />
              </Routes>
            </Suspense>
          </BrowserRouter>
        </AuthProvider>
      </ToastProvider>
    </QueryClientProvider>
  </StrictMode>,
)
