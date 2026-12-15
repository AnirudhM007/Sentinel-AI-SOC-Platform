import { useRef, useEffect, useState, type FC } from 'react';
import { apiClient } from '../api/client';
import { Investigation, InvestigationTraceStep, IncidentReport } from '../types';
import { Download } from 'lucide-react';
import { SeverityBadge } from '../components/SeverityBadge';
import { TerminalTrace } from '../components/TerminalTrace';
import { eventLabel } from '../components/EventLine';
import {
  ReportSummary, ReportTimeline, ResponseActions, TechniqueMappings, ThreatFindings,
} from '../components/ReportSections';

interface InvestigationViewProps {
  initialInvestigationId?: string;
  initialAlertId?: string;
  initialTitle?: string;
}

export const InvestigationView: FC<InvestigationViewProps> = ({
  initialInvestigationId,
  initialAlertId,
  initialTitle,
}) => {
  const [investigations, setInvestigations] = useState<Investigation[]>([]);
  const [selectedInv, setSelectedInv] = useState<Investigation | null>(null);
  const [traces, setTraces] = useState<InvestigationTraceStep[]>([]);
  const [report, setReport] = useState<IncidentReport | null>(null);
  const [loading, setLoading] = useState(false);
  const [activeTab, setActiveTab] = useState<'summary' | 'timeline' | 'mitre' | 'threat' | 'remediation' | 'traces'>('summary');
  const [isStartingNew, setIsStartingNew] = useState(false);

  const startedAlert = useRef<string | undefined>(undefined);
  const [error, setError] = useState('');

  // Fetch list of investigations
  const loadInvestigations = async (selectId?: string) => {
    try {
      setLoading(true);
      const data = await apiClient.getInvestigations();
      setInvestigations(data);

      const targetId = selectId || initialInvestigationId || (data.length > 0 ? data[0].investigation_id : null);
      if (targetId) {
        await loadInvestigationDetails(targetId);
      }
    } catch (err) {
      setError('Could not load investigations list. Please try again.');
    } finally {
      setLoading(false);
    }
  };

  const loadInvestigationDetails = async (id: string) => {
    try {
      setLoading(true);
      const invData = await apiClient.getInvestigationDetail(id);
      setSelectedInv(invData);
      setTraces(invData.agent_traces || []);
      setReport(invData.report || null);
    } catch (err) {
      setError('Could not load investigation details. Please try again.');
    } finally {
      setLoading(false);
    }
  };

  const handleStartInvestigation = async (alertId?: string, title?: string) => {
    try {
      setError('');
      setIsStartingNew(true);
      setActiveTab('summary');
      const res = await apiClient.startInvestigation({
        alert_id: alertId || initialAlertId,
        title: title || initialTitle || 'Autonomous Security Investigation',
      });
      await loadInvestigations(res.investigation_id);
    } catch (err) {
      setError('Could not start investigation. Please try again.');
    } finally {
      setIsStartingNew(false);
    }
  };

  useEffect(() => {
    if (initialAlertId && !initialInvestigationId) {
      // StrictMode can replay mount effects. Create at most one case for this selection.
      if (startedAlert.current === initialAlertId) return;
      startedAlert.current = initialAlertId;
      void handleStartInvestigation(initialAlertId, initialTitle);
    } else {
      loadInvestigations();
    }
  }, [initialInvestigationId, initialAlertId]);

  const handleDownloadPdf = () => {
    if (!selectedInv) return;
    const url = apiClient.getPdfReportUrl(selectedInv.investigation_id);
    window.open(url, '_blank');
  };

  const handleExportJson = () => {
    if (!report) return;
    const dataStr = 'data:text/json;charset=utf-8,' + encodeURIComponent(JSON.stringify(report, null, 2));
    const dlAnchor = document.createElement('a');
    dlAnchor.setAttribute('href', dataStr);
    dlAnchor.setAttribute('download', `${selectedInv?.investigation_id}_report.json`);
    dlAnchor.click();
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap gap-3 justify-between items-center">
        <h1 className="page-title">Investigations</h1>
        <div className="flex flex-wrap gap-2 min-w-0 max-w-full">
          {investigations.length > 0 && <select aria-label="Saved investigations" className="field max-w-full" title={selectedInv?.title}
            value={selectedInv?.investigation_id ?? ''} disabled={loading || isStartingNew}
            onChange={e => { setError(''); setActiveTab('summary'); loadInvestigationDetails(e.target.value); }}>
            {investigations.map(i => <option key={i.investigation_id} value={i.investigation_id} title={i.title}>{i.investigation_id} · {eventLabel(i.severity)}</option>)}
          </select>}
          <button className="secondary" disabled={loading || isStartingNew} onClick={() => handleStartInvestigation()}>
            {isStartingNew ? 'Investigating…' : initialAlertId ? 'Run again' : 'New investigation'}
          </button>
        </div>
      </div>
      {error && <p className="text-amber-200" role="alert">{error}</p>}
      {isStartingNew || loading ? <p className="muted" role="status">{isStartingNew ? 'Investigating the selected evidence…' : 'Loading report…'}</p> : selectedInv ? (
        <div className="space-y-5">
          <div className="panel p-5 flex flex-wrap gap-4 items-center justify-between">
            <div className="min-w-0">
              <h2 className="section-title break-words">{selectedInv.title.replace(/^Investigation: /, '')}</h2>
              <div className="mt-2 flex flex-wrap items-center gap-3 text-xs text-zinc-400">
                <SeverityBadge severity={selectedInv.severity}/>{eventLabel(selectedInv.status)}
                <time>{selectedInv.created_at?.slice(0, 19).replace('T', ' ')}</time>
              </div>
            </div>
            <div className="flex flex-wrap gap-2">
              <button className="secondary" disabled={!report} onClick={handleExportJson}>Export JSON</button>
              <button className="action" disabled={!report} onClick={handleDownloadPdf}><Download size={16}/>Export PDF</button>
            </div>
          </div>
          {!!report?.validation_notes?.length && <div className="notice wrap-anywhere">
            <strong>Review needed</strong>
            {report.validation_notes.map((note, i) => <p key={i}>{note}</p>)}
          </div>}
          <div className="tabs">
            {([
              ['summary', 'Summary'], ['timeline', 'Timeline'], ['mitre', 'MITRE ATT&CK'],
              ['threat', 'Threat intelligence'], ['remediation', 'Response'], ['traces', `Agent steps (${traces.length})`],
            ] as const).map(([id, label]) => (
              <button key={id} aria-pressed={activeTab === id} onClick={() => setActiveTab(id)}>{label}</button>
            ))}
          </div>
          {activeTab === 'traces' ? <TerminalTrace traces={traces}/> : !report ? (
            <p className="panel p-5 muted">No report is available for this case. Check Agent steps for details.</p>
          ) : (
            <>
              {activeTab === 'summary' && <ReportSummary report={report}/>}
              {activeTab === 'timeline' && <ReportTimeline report={report}/>}
              {activeTab === 'mitre' && <TechniqueMappings report={report}/>}
              {activeTab === 'threat' && <ThreatFindings report={report}/>}
              {activeTab === 'remediation' && <ResponseActions report={report}/>}
            </>
          )}
        </div>
      ) : (
        <p className="panel p-6 muted">Choose an alert to investigate or start a new investigation with recent events.</p>
      )}
    </div>
  );
};
