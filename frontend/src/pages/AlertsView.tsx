import { useEffect, useState } from 'react';
import { ChevronRight, Search } from 'lucide-react';
import { apiClient } from '../api/client';
import type { Alert } from '../types';
import { SeverityBadge } from '../components/SeverityBadge';

import { EventLine, eventLabel } from '../components/EventLine';
import { InspectorDialog } from '../components/InspectorDialog';

interface AlertsViewProps {
  onStartInvestigation: (alert: Alert) => void;
  initialML?: boolean;
  initialAlertId?: string;
}

const formatTime = (value: string) => value?.slice(0, 19).replace('T', ' ') || 'Time unknown';
const labels: Record<string, string> = {
  failed_logins: 'Failed logins', successful_logins: 'Successful logins',
  unique_targeted_users: 'Distinct user values', off_hours_ratio: 'Events outside 06:00–20:00',
  avg_hour_of_day: 'Average hour', unique_source_ips: 'Source IPs',
  privilege_event_count: 'Privilege events', total_event_volume: 'Total events',
};

function displayValue(key: string, value: number) {
  return key === 'off_hours_ratio' ? Math.round(value * 100) + '%' : value;
}

function Inspector({ alert, dismiss, investigate }: {
  alert: Alert; dismiss: () => void; investigate: (alert: Alert) => void;
}) {
  const [detail, setDetail] = useState<Alert>();
  const [error, setError] = useState(false);
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    let current = true;
    setError(false);
    apiClient.getAlertDetail(alert.alert_id)
      .then(data => { if (current) setDetail(data); })
      .catch(() => { if (current) setError(true); });
    return () => { current = false; };
  }, [alert.alert_id, attempt]);

  const selected = detail ?? alert;
  const fields = selected.relevant_fields ?? {};
  const events = [...(detail?.triggering_events ?? [])].sort((a, b) => a.timestamp.localeCompare(b.timestamp));
  const features: {feature: string; observed_value: number; baseline_mean: number}[] =
    fields.top_contributing_features ?? [];

  return (
    <InspectorDialog title={selected.title} dismiss={dismiss}
      metadata={<><SeverityBadge severity={selected.severity}/><span className="metadata">{selected.alert_id}</span></>}
      action={<button className="action" onClick={() => { dismiss(); investigate(selected); }}>
        {selected.investigation_id ? 'Open report' : 'Investigate'} <ChevronRight size={16}/>
      </button>}>
      {features.length > 0 ? (
        <section>
          <h3 className="section-title">Why this host stood out</h3>
          <p className="muted mt-1">Isolation Forest score {fields.anomaly_score}. This score measures how unusual the activity was.</p>
          <table className="w-full text-sm mt-3 wrap-anywhere text-right tabular-nums">
            <thead className="text-zinc-400 text-xs"><tr><th className="text-left py-2 font-normal">Signal</th><th className="font-normal">Observed</th><th className="font-normal pl-3">Baseline mean</th></tr></thead>
            <tbody>{features.map(f => (
              <tr key={f.feature} className="border-t border-white/10">
                <td className="text-left py-2 pr-2">{labels[f.feature] ?? f.feature}</td>
                <td className="text-emerald-300">{displayValue(f.feature, f.observed_value)}</td>
                <td>{displayValue(f.feature, f.baseline_mean)}</td>
              </tr>
            ))}</tbody>
          </table>
          <p className="mt-2 text-xs text-zinc-400">Baseline trained on 50 synthetic hosts. Missing usernames may count as “unknown”.</p>
        </section>
      ) : <p className="text-sm leading-relaxed">{selected.description}</p>}
      <section>
        <h3 className="section-title mb-2">Linked events {detail && '· ' + events.length}</h3>
        {error ? <div role="alert" className="muted">Couldn’t load events. <button className="subtle" onClick={() => setAttempt(n => n + 1)}>Retry</button></div>
          : !detail ? <p role="status" className="muted">Loading evidence…</p>
          : !events.length ? <p className="muted">No matching events were saved.</p>
          : <ol className="event-line mt-4">{events.map(event => (
            <EventLine key={event.event_id} timestamp={event.timestamp}>
              <details>
                <summary className="disclosure hover:text-emerald-300">
                  <span className="wrap-anywhere">
                    {eventLabel(event.event_type)}
                    <span className="block text-zinc-400">{[event.username, event.source_ip].filter(Boolean).join(' · ')}</span>
                  </span>
                  <ChevronRight size={16}/>
                </summary>
                <pre className="raw-data mt-2">{event.raw_event}</pre>
              </details>
            </EventLine>
          ))}</ol>}
      </section>
      <details className="muted">
        <summary>Technical details</summary>
        <pre className="text-xs whitespace-pre-wrap break-all mt-2">{selected.rule_id}{'\n'}{JSON.stringify(fields, null, 2)}</pre>
      </details>
    </InspectorDialog>
  );
}

export function AlertsView({ onStartInvestigation, initialAlertId, initialML }: AlertsViewProps) {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(false);
  const [filter, setFilter] = useState(initialML ? 'ML anomalies' : 'All');
  const [query, setQuery] = useState('');
  const [selected, setSelected] = useState<Alert | null>(null);
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    let current = true;
    setLoading(true);
    setError(false);
    apiClient.getAlerts({limit: 200}).then(data => {
      if (!current) return;
      setAlerts(data);
      setSelected(data.find(a => a.alert_id === initialAlertId) ?? null);
    }).catch(() => { if (current) setError(true); })
      .finally(() => { if (current) setLoading(false); });
    return () => { current = false; };
  }, [attempt, initialAlertId]);

  const matches = alerts.filter(a => [a.title, a.description, a.alert_id, a.rule_id, a.severity, a.relevant_fields?.hostname]
    .join(' ').toLowerCase().includes(query.trim().toLowerCase()));
  const groups: Record<string, Alert[]> = {
    All: matches, Rules: matches.filter(a => a.detection_type === 'RULE'),
    'ML anomalies': matches.filter(a => a.detection_type === 'ML_ANOMALY'),
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap justify-between items-center gap-4">
        <div><h1 className="page-title">Alerts</h1>
          <p className="muted mt-1">Inspect an alert to review the events behind it.{alerts.length === 200 && ' Showing the latest 200 alerts.'}</p>
        </div>
        <label className="field flex gap-2 items-center w-full sm:w-72">
          <Search size={16} className="text-zinc-400"/>
          <input type="search" aria-label="Search alerts" className="w-full min-w-0 outline-none" placeholder="Search alerts, hosts or IDs" value={query} onChange={e => setQuery(e.target.value)}/>
        </label>
      </div>
      <div className="tabs">{Object.entries(groups).map(([name, group]) => (
        <button key={name} aria-pressed={filter === name} onClick={() => setFilter(name)}>{name} <span className="ml-1 text-zinc-400">{group.length}</span></button>
      ))}</div>
      <div className="panel rows">
        {loading ? <p role="status" className="muted p-6">Loading alerts…</p>
          : error ? <div role="alert" className="p-5">Couldn’t load alerts. <button className="subtle" onClick={() => setAttempt(n => n + 1)}>Retry</button></div>
          : !groups[filter].length ? <p className="muted p-6">{alerts.length ? 'No matches. Try a different search or filter.' : 'Load a sample or upload a file in Import & demos.'}</p>
          : groups[filter].map(a => (
            <article key={a.alert_id} className="flex items-center gap-3 sm:gap-5 px-4 sm:px-5 py-4 hover:bg-white/[.025]">
              <div className="hidden sm:block w-24 shrink-0"><SeverityBadge severity={a.severity}/></div>
              <div className="min-w-0 flex-1">
                <div className="sm:hidden mb-1"><SeverityBadge severity={a.severity}/></div>
                <h2 className="font-medium text-base break-words">{a.title}</h2>
                <div className="flex flex-wrap gap-x-3 gap-y-1 mt-1 text-xs text-zinc-400">
                  <span>{a.detection_type === 'RULE' ? 'Rule' : 'Isolation Forest'}</span>
                  <span>{a.triggering_event_ids.length} linked {a.triggering_event_ids.length === 1 ? 'event' : 'events'}</span>
                  <time>{formatTime(a.timestamp)}</time>
                  <span className="metadata" title={a.alert_id}>#{a.alert_id.slice(-6)}</span>
                  {a.investigation_id && <span className="text-emerald-300">Report available</span>}
                </div>
              </div>
              <button className="secondary shrink-0" aria-haspopup="dialog" onClick={() => setSelected(a)}>Inspect <ChevronRight size={16}/></button>
            </article>
          ))}
      </div>
      {selected && <Inspector alert={selected} dismiss={() => setSelected(null)} investigate={onStartInvestigation}/>}
    </div>
  );
}
