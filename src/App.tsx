/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import React from 'react';
import { SocProvider, useSoc } from './context/SocContext';
import { SocShell } from './components/layout/SocShell';
import { OverviewDashboard } from './components/views/OverviewDashboard';
import { SecurityMonitoring } from './components/views/SecurityMonitoring';
import { AlertCenter } from './components/views/AlertCenter';
import { AlertManagement } from './components/views/AlertManagement';
import { AlertInvestigation } from './components/views/AlertInvestigation';
import { ThreatIntelligence } from './components/views/ThreatIntelligence';
import { UrlPathAnalysis } from './components/views/UrlPathAnalysis';
import { HuaweiWafAnalytics } from './components/views/HuaweiWafAnalytics';
import { SecuronixQueryGenerator } from './components/views/SecuronixQueryGenerator';
import { IncidentManagement } from './components/views/IncidentManagement';
import { EscalationManagement } from './components/views/EscalationManagement';
import { ReportsAnalytics } from './components/views/ReportsAnalytics';
import { AiSocAssistant } from './components/views/AiSocAssistant';
import { SettingsView } from './components/views/SettingsView';

const ActiveWorkspace: React.FC = () => {
  const { activeNav } = useSoc();

  switch (activeNav) {
    case 'overview':
      return <OverviewDashboard />;
    case 'monitoring':
      return <SecurityMonitoring />;
    case 'alert-center':
      return <AlertCenter />;
    case 'alerts':
      return <AlertManagement />;
    case 'investigation':
      return <AlertInvestigation />;
    case 'threat-intel':
      return <ThreatIntelligence />;
    case 'url-analysis':
      return <UrlPathAnalysis />;
    case 'huawei-waf':
      return <HuaweiWafAnalytics />;
    case 'securonix-query':
      return <SecuronixQueryGenerator />;
    case 'incidents':
      return <IncidentManagement />;
    case 'escalations':
      return <EscalationManagement />;
    case 'reports':
      return <ReportsAnalytics />;
    case 'assistant':
      return <AiSocAssistant />;
    case 'settings':
      return <SettingsView />;
    default:
      return <OverviewDashboard />;
  }
};

export default function App() {
  return (
    <SocProvider>
      <SocShell>
        <ActiveWorkspace />
      </SocShell>
    </SocProvider>
  );
}
