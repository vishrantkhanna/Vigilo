// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and Vigilo contributors
import { Route, Routes } from 'react-router-dom';
import { Layout } from './components/Layout.js';
import { SessionProvider } from './lib/session.js';
import { LoginPage } from './pages/Login.js';
import { OverviewPage } from './pages/Overview.js';
import { FindingsPage } from './pages/Findings.js';
import { FindingDetailPage } from './pages/FindingDetail.js';
import { AssetsPage } from './pages/Assets.js';
import { AssetDetailPage } from './pages/AssetDetail.js';
import { AssetGroupsPage } from './pages/AssetGroups.js';
import { FixGroupsPage } from './pages/FixGroups.js';
import { ProjectsPage, ProjectDetailPage } from './pages/Projects.js';
import { RiskAcceptancesPage } from './pages/RiskAcceptances.js';
import { ImportsPage } from './pages/Imports.js';
import { ScanDiffPage } from './pages/ScanDiff.js';
import { EmergingPage } from './pages/Emerging.js';
import { ReportsPage } from './pages/Reports.js';
import { SettingsPage } from './pages/Settings.js';
import { AssistantPage } from './pages/Assistant.js';

export function App() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route
        element={
          <SessionProvider>
            <Layout />
          </SessionProvider>
        }
      >
        <Route index element={<OverviewPage />} />
        <Route path="findings" element={<FindingsPage />} />
        <Route path="findings/:id" element={<FindingDetailPage />} />
        <Route path="assets" element={<AssetsPage />} />
        <Route path="assets/:id" element={<AssetDetailPage />} />
        <Route path="asset-groups" element={<AssetGroupsPage />} />
        <Route path="fix-groups" element={<FixGroupsPage />} />
        <Route path="projects" element={<ProjectsPage />} />
        <Route path="projects/:id" element={<ProjectDetailPage />} />
        <Route path="risk-acceptances" element={<RiskAcceptancesPage />} />
        <Route path="imports" element={<ImportsPage />} />
        <Route path="imports/:scanId" element={<ScanDiffPage />} />
        <Route path="emerging" element={<EmergingPage />} />
        <Route path="reports" element={<ReportsPage />} />
        <Route path="settings" element={<SettingsPage />} />
        <Route path="assistant" element={<AssistantPage />} />
        <Route path="*" element={<div className="p-6"><h1>Page Not Found</h1><p className="text-muted">That page does not exist.</p></div>} />
      </Route>
    </Routes>
  );
}
