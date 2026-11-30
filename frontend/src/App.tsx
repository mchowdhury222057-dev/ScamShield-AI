import { lazy, Suspense } from 'react';
import { Route, Routes } from 'react-router-dom';
import { AppShell, RequireAuth } from './components/layout/AppShell';
import { Spinner } from './components/ui/primitives';
import LoginPage from './pages/LoginPage';
import ScannerPage from './pages/ScannerPage';
import NotFoundPage from './pages/NotFoundPage';

const RedactionPreviewPage = lazy(() => import('./pages/RedactionPreviewPage'));
const VerdictPage = lazy(() => import('./pages/VerdictPage'));
const OcrBreakdownPage = lazy(() => import('./pages/OcrBreakdownPage'));
const RadarPage = lazy(() => import('./pages/RadarPage'));
const TelemetryPage = lazy(() => import('./pages/TelemetryPage'));
const PoliciesPage = lazy(() => import('./pages/PoliciesPage'));

export default function App() {
  return (
    <Suspense fallback={<Spinner className="min-h-[50vh]" />}>
      <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route element={<RequireAuth />}>
          <Route element={<AppShell />}>
            <Route index element={<ScannerPage />} />
            <Route path="scan/preview" element={<RedactionPreviewPage />} />
            <Route path="scan/:id/verdict" element={<VerdictPage />} />
            <Route path="scan/:id/ocr" element={<OcrBreakdownPage />} />
            <Route path="radar" element={<RadarPage />} />
            <Route element={<RequireAuth admin />}>
              <Route path="admin/telemetry" element={<TelemetryPage />} />
              <Route path="admin/policies" element={<PoliciesPage />} />
            </Route>
            <Route path="*" element={<NotFoundPage />} />
          </Route>
        </Route>
      </Routes>
    </Suspense>
  );
}
