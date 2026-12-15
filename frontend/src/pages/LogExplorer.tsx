import { useEffect, useState } from 'react';
import { ChevronRight, Search } from 'lucide-react';
import { apiClient } from '../api/client';
import type { LogEvent } from '../types';
import { SeverityBadge } from '../components/SeverityBadge';
import { InspectorDialog } from '../components/InspectorDialog';
import { eventLabel } from '../components/EventLine';

const emptyFilters = { search: '', severity: '', event_type: '', hostname: '', source_ip: '' };
const levels = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL'];
const eventTypes = ['AUTH_FAILURE', 'AUTH_SUCCESS', 'PRIVILEGE_ESCALATION', 'USER_CREATE', 'PROCESS_CREATE', 'NETWORK_CONNECT'];

export function LogExplorer() {
  const [logs, setLogs] = useState<LogEvent[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(false);
  const [selectedLog, setSelectedLog] = useState<LogEvent | null>(null);
  const [filters, setFilters] = useState(emptyFilters);
  const [query, setQuery] = useState(emptyFilters);

  useEffect(() => {
    let current = true;
    setLoading(true);
    setError(false);
    const params = Object.fromEntries(Object.entries(query).filter(([, value]) => value !== ''));
    apiClient.getLogs({ ...params, limit: 100 })
      .then(data => { if (current) setLogs(data); })
      .catch(() => { if (current) setError(true); })
      .finally(() => { if (current) setLoading(false); });
    return () => { current = false; };
  }, [query]);

  function changeFilter(field: keyof typeof filters, value: string) {
    const updated = { ...filters, [field]: value };
    setFilters(updated);
    if (field === 'severity' || field === 'event_type') setQuery(updated);
  }

  return (
    <div className="space-y-5">
      <header className="flex items-center justify-between gap-3">
        <h1 className="page-title">Logs</h1>
        <p className="muted" role="status">
          {loading ? 'Searching…' : error ? '' : logs.length === 100 ? 'Latest 100 matches' : logs.length + (logs.length === 1 ? ' event' : ' events')}
        </p>
      </header>
      <form className="panel p-4 sm:p-5 space-y-4" onSubmit={e => { e.preventDefault(); setQuery({ ...filters }); }}>
        <div className="flex gap-2 flex-wrap">
          <label className="field flex items-center gap-2 w-full sm:flex-1">
            <Search size={16} className="text-zinc-400"/>
            <input type="search" aria-label="Search logs" placeholder="Search logs, commands, hosts or users"
              className="min-w-0 flex-1 outline-none" value={filters.search} onChange={e => changeFilter('search', e.target.value)}/>
          </label>
          <button type="button" className="secondary" onClick={() => { setFilters(emptyFilters); setQuery({ ...emptyFilters }); }}>Clear filters</button>
          <button className="action" disabled={loading}>Search</button>
        </div>
        <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-3">
          <label className="muted min-w-0">Severity
            <select className="field block mt-1 w-full" value={filters.severity} onChange={e => changeFilter('severity', e.target.value)}>
              <option value="">All severities</option>
              {levels.map(level => <option key={level} value={level}>{eventLabel(level)}</option>)}
            </select>
          </label>
          <label className="muted min-w-0">Event type
            <select className="field block mt-1 w-full" value={filters.event_type} onChange={e => changeFilter('event_type', e.target.value)}>
              <option value="">All event types</option>
              {eventTypes.map(type => <option key={type} value={type}>{eventLabel(type)}</option>)}
            </select>
          </label>
          <label className="muted min-w-0">Host
            <input className="field block mt-1 w-full" placeholder="Any host" value={filters.hostname} onChange={e => changeFilter('hostname', e.target.value)}/>
          </label>
          <label className="muted min-w-0">Source IP
            <input className="field block mt-1 w-full" placeholder="Any address" value={filters.source_ip} onChange={e => changeFilter('source_ip', e.target.value)}/>
          </label>
        </div>
      </form>

      {error ? <p className="notice" role="alert">Couldn’t load events. Check the connection and search again.</p>
        : !logs.length ? <p className="panel p-5 muted">{loading ? 'Loading events…' : 'No events match these filters.'}</p>
        : <section className="panel rows" aria-label="Log events" aria-busy={loading}>
          <div className="log-row hidden md:grid text-xs text-zinc-400">
            <span>Time</span><span>Severity</span><span>Event and user</span><span>Host and source IP</span>
            <span className="hidden xl:block">Command or payload</span>
          </div>
          {logs.map(event => (
            <button key={event.event_id} className="log-row grid hover:bg-white/5 text-sm text-left w-full" aria-haspopup="dialog"
              onClick={() => setSelectedLog(event)}>
              <time className="metadata">
                <span className="text-zinc-200 block">{event.timestamp?.slice(11, 19)}</span>
                {event.timestamp?.slice(0, 10)}
              </time>
              <SeverityBadge severity={event.severity}/>
              <span className="wrap-anywhere">
                {eventLabel(event.event_type)}
                <span className="block text-zinc-400">{event.username || '—'}</span>
              </span>
              <span className="wrap-anywhere">{event.hostname}<span className="block metadata">{event.source_ip}</span></span>
              <span className="hidden xl:block metadata truncate">{event.command_line || event.raw_event}</span>
              <span className="flex gap-1 items-center text-zinc-300 max-md:col-span-full md:justify-self-end">Raw <ChevronRight size={16}/></span>
            </button>
          ))}
        </section>}
      {selectedLog && (
        <InspectorDialog title={eventLabel(selectedLog.event_type)} dismiss={() => setSelectedLog(null)}
          metadata={<><SeverityBadge severity={selectedLog.severity}/><span className="metadata">{selectedLog.event_id}</span></>}>
          <dl className="grid grid-cols-2 sm:grid-cols-4 gap-4 text-sm wrap-anywhere">
            <div><dt className="muted">Event type</dt><dd>{selectedLog.event_type}</dd></div>
            <div><dt className="muted">Native ID</dt><dd>{selectedLog.event_id_native || '—'}</dd></div>
            <div><dt className="muted">Status</dt><dd>{selectedLog.status}</dd></div>
            <div><dt className="muted">Time</dt><dd>{selectedLog.timestamp?.slice(0, 19).replace('T', ' ')}</dd></div>
          </dl>
          <section><h3 className="section-title mb-2">Original log</h3><pre className="raw-data">{selectedLog.raw_event}</pre></section>
          <details>
            <summary className="disclosure">Normalized metadata <ChevronRight size={16}/></summary>
            <pre className="raw-data mt-3">{JSON.stringify(selectedLog, null, 2)}</pre>
          </details>
        </InspectorDialog>
      )}
    </div>
  );
}
