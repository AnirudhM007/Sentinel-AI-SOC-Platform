import { lazy, Suspense, useEffect, useState } from 'react';
import { ArrowRight, ChevronRight, RefreshCw, Upload } from 'lucide-react';
import { apiClient } from '../api/client';
import type { DashboardSummary } from '../types';
import { SeverityBadge, severityColors } from '../components/SeverityBadge';

const ActivityChart = lazy(() => import('../components/ActivityChart'));

interface DashboardProps {
  onNavigate: (tab: string, context?: { ml?: boolean; alert_id?: string; investigation_id?: string }) => void;
}

export function Dashboard({ onNavigate }: DashboardProps) {
  const [summary, setSummary] = useState<DashboardSummary>();
  const [loading, setLoading] = useState(true);
  const [showActivity, setShowActivity] = useState(false);
  const [failed, setFailed] = useState(false);

  async function refresh() {
    setLoading(true);
    setFailed(false);
    try { setSummary(await apiClient.getDashboardSummary()); }
    catch { setFailed(true); }
    finally { setLoading(false); }
  }
  useEffect(() => { void refresh(); }, []);

  const metrics = [
    ['Events', summary?.total_events, 'logs'],
    ['Alerts', summary?.total_alerts, 'alerts'],
    ['ML anomalies', summary?.anomaly_count, 'alerts'],
    ['Investigations', summary?.total_investigations, 'investigation'],
  ] as const;

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap gap-4 justify-between items-center">
        <div><h1 className="page-title">Overview</h1>
          <p className="muted mt-1">Saved activity, including sample imports</p>
        </div>
        <div className="flex gap-2">
          <button className="secondary" onClick={refresh} disabled={loading} aria-label="Refresh overview"><RefreshCw size={16}/></button>
          <button className="action" onClick={() => onNavigate('scenarios')}><Upload size={16}/> Import & demos</button>
        </div>
      </header>
      {failed && <p role="alert" className="text-amber-200">Couldn’t refresh the overview. Check the backend connection and try again.</p>}
      <div className="panel grid grid-cols-2 sm:grid-cols-4 overflow-hidden">
        {metrics.map(([label, value, target]) => (
          <button key={label} className="text-left p-5 sm:p-6 hover:bg-white/5 border-white/10 even:border-l sm:not-first:border-l max-sm:nth-[n+3]:border-t"
            onClick={() => onNavigate(target, label === 'ML anomalies' ? { ml: true } : undefined)}>
            <span className="muted">{label}</span>
            <span className="mt-1 block font-semibold text-3xl tabular-nums">{value?.toLocaleString() ?? '—'}</span>
          </button>
        ))}
      </div>
      {summary && !summary.total_events && <div className="panel p-8">
        <h2 className="section-title">Start with a sample</h2>
        <p className="muted mt-1 mb-4">Try the simulated SSH login activity or import your own logs.</p>
        <button className="action" onClick={() => onNavigate('scenarios')}>Choose data <ArrowRight size={16}/></button>
      </div>}
      {summary && summary.total_events > 0 && <>
        <div className="grid lg:grid-cols-[1.65fr_1fr] gap-5 items-start">
          <section className="panel">
            <div className="flex items-center justify-between p-5 pb-3">
              <h2 className="section-title">Recent alerts</h2>
              <button className="subtle" onClick={() => onNavigate('alerts')}>View all <ArrowRight size={16}/></button>
            </div>
            <div className="rows">{summary.recent_alerts.map(a => (
              <button key={a.alert_id} className="flex gap-4 items-center w-full text-left px-5 py-4 hover:bg-white/5"
                onClick={() => onNavigate('alerts', {alert_id: a.alert_id})}>
                <span className="flex-1 min-w-0 grid sm:grid-cols-[5rem_1fr_auto] items-center gap-1 sm:gap-3">
                  <SeverityBadge severity={a.severity}/>
                  <span className="text-sm wrap-anywhere">{a.title}</span>
                  <span className="metadata flex items-center gap-3 sm:block sm:text-right">
                    <time className="block" title={a.timestamp}>{a.timestamp?.slice(0,19).replace('T',' ')}</time>
                    <span title={a.alert_id}>#{a.alert_id.slice(-6)}</span>
                  </span>
                </span>
                <ChevronRight size={16} className="text-zinc-400"/>
              </button>
            ))}</div>
            {!summary.recent_alerts.length && <p className="muted p-5">No alerts yet.</p>}
          </section>
          <div className="space-y-5 min-w-0">
            <section className="panel p-5">
              <h2 className="section-title mb-4">Alert severity</h2>
              {Object.entries(summary.severity_distribution).map(([name, count]) => (
                <div key={name} className="flex gap-3 items-center py-2">
                  <span className="w-28"><SeverityBadge severity={name}/></span>
                  <div className="flex-1 rounded h-2 bg-white/5">
                    <div className={`h-full rounded bg-current ${severityColors[name] ?? 'text-zinc-400'}`}
                      style={{width: (100 * count / (summary.total_alerts || 1)) + '%'}}/>
                  </div>
                  <span className="text-sm min-w-6 text-right">{count}</span>
                </div>
              ))}
            </section>
            <section className="panel p-5">
              <h2 className="section-title mb-3">Latest reports</h2>
              {summary.recent_investigations.slice(0,3).map(i => (
                <button className="block text-left w-full py-3 hover:text-emerald-300" key={i.investigation_id}
                  onClick={() => onNavigate('investigation', { investigation_id: i.investigation_id })}>
                  <span className="block metadata">{i.investigation_id}</span>
                  <span className="text-sm block wrap-anywhere">{i.title.replace(/^Investigation: /, '')}</span>
                </button>
              ))}
              {!summary.recent_investigations.length && <p className="muted">Investigate an alert to create a report.</p>}
            </section>
          </div>
        </div>
        <details className="panel p-5" onToggle={e => setShowActivity(e.currentTarget.open)}>
          <summary className="section-title">Event activity and hosts</summary>
          <div className="grid md:grid-cols-2 gap-6 mt-4">
            {showActivity && <Suspense fallback={<p className="muted" role="status">Loading chart…</p>}>
              <ActivityChart data={summary.event_activity_chart}/>
            </Suspense>}
            <div><h3 className="muted mb-2">Most active hosts</h3>
              {summary.top_affected_hosts.map(h => <p key={h.hostname} className="flex justify-between gap-2 py-2 text-sm"><span className="break-all">{h.hostname}</span> {h.event_count}</p>)}
            </div>
          </div>
        </details>
      </>}
    </div>
  );
}
