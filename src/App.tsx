/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { ThemeProvider } from './context/ThemeContext';
import { ToastProvider } from './context/ToastContext';
import { AppLayout } from './components/layout/AppLayout';
import { InspectorPage } from './pages/InspectorPage';
import { JwksPage } from './pages/JwksPage';
import { ComparePage } from './pages/ComparePage';
import { GeneratorPage } from './pages/GeneratorPage';
import { TimestampPage } from './pages/TimestampPage';
import { DocsPage } from './pages/DocsPage';

export default function App() {
  return (
    <ThemeProvider>
      <ToastProvider>
        <BrowserRouter>
          <AppLayout>
            <Routes>
              <Route path="/" element={<InspectorPage />} />
              <Route path="/jwks" element={<JwksPage />} />
              <Route path="/compare" element={<ComparePage />} />
              <Route path="/generator" element={<GeneratorPage />} />
              <Route path="/timestamps" element={<TimestampPage />} />
              <Route path="/docs" element={<DocsPage />} />
              <Route path="*" element={<Navigate to="/" replace />} />
            </Routes>
          </AppLayout>
        </BrowserRouter>
      </ToastProvider>
    </ThemeProvider>
  );
}
