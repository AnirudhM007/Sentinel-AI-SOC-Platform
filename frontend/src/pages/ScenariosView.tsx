import { useEffect, useState } from 'react';
import { ArrowRight, FileUp, Play } from 'lucide-react';
import { apiClient } from '../api/client';
import type { ScenarioMeta } from '../types';

interface ImportResult {
  events_ingested?: number;
  alerts_generated: number;
  rule_alerts_count?: number;
  ml_alerts_count?: number;
  stats?: { format_detected: string; duplicates_dropped: number };
}

export function ScenariosView({ onNavigate, maxUpload }: { maxUpload?: number; onNavigate: (tab: string) => void }) {
  const [scenarios, setScenarios] = useState<ScenarioMeta[]>([]);
  const [sample, setSample] = useState('');
  const [file, setFile] = useState<File>();
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<ImportResult>();
  const [error, setError] = useState('');
  const [sampleError, setSampleError] = useState(false);
  const selected = scenarios.find(s => s.id === sample);
  useEffect(() => {
    apiClient.getScenarios().then(items => {
      setScenarios(items);
      setSample(items[0]?.id ?? '');
    }).catch(() => setSampleError(true));
  }, []);

  async function ingest(source: 'file' | 'sample') {
    if (busy || (source === 'file' && !file)) return;
    setBusy(true);
    setResult(undefined);
    setError('');
    try {
      const data = source === 'sample' ? (await apiClient.loadScenario(sample)).result : await apiClient.uploadLogs(file!);
      if (!data.events_ingested) setError('No events were imported. Check the file format and column names.');
      else setResult(data);
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Import failed. Check the file format and backend connection.');
    } finally { setBusy(false); }
  }

  return (
    <div className="space-y-6">
      <header><h1 className="page-title">Import & demos</h1>
        <p className="muted mt-1">Each import adds events to your history. Loading the same sample again can create repeated alerts.</p>
      </header>
      <div className="grid md:grid-cols-2 gap-5">
        <section className="panel p-4 sm:p-6 flex flex-col items-start gap-4">
          <h2 className="section-title">Try a simulated scenario</h2>
          {sampleError ? <p role="alert">Couldn’t load samples. Reopen this page to retry.</p> : <>
            <select className="field w-full" aria-label="Demo scenario" value={sample} disabled={busy}
              onChange={e => {setSample(e.target.value); setResult(undefined); setError('');}}>
              {scenarios.map(s => <option key={s.id} value={s.id}>{s.title}</option>)}
            </select>
            <p className="muted flex-1">{selected?.description}</p>
            <button className={file || result ? 'secondary' : 'action'} disabled={!selected || busy} onClick={() => ingest('sample')}><Play size={16}/>Load sample</button>
          </>}
        </section>
        <section className="panel p-4 sm:p-6 flex flex-col items-start gap-4">
          <h2 className="section-title">Upload a file</h2>
          <p className="muted">Linux authentication logs, Windows event CSV, JSON, CSV or saved packet captures. {maxUpload && `Up to ${maxUpload} MB.`}</p>
          <input aria-label="Choose log or capture" type="file" disabled={busy} accept=".log,.txt,.csv,.json,.pcap,.pcapng,.cap"
            className="w-full text-sm text-zinc-400 file:mr-3 file:px-3 file:py-2 file:bg-white/10 file:text-white file:rounded-lg file:cursor-pointer"
            onChange={e => {setFile(e.target.files?.[0]); setResult(undefined); setError('');}}/>
          <button className={file && !result ? 'action mt-auto' : 'secondary mt-auto'} disabled={!file || busy} onClick={() => ingest('file')}><FileUp size={16}/>Import file</button>
        </section>
      </div>
      {busy && <p role="status">Reading events and checking for alerts…</p>}
      {error && <p className="text-amber-200" role="alert">{error}</p>}
      {result && <section className="panel p-5 flex flex-wrap gap-4 items-center justify-between" role="status">
        <div>
          <h2 className="section-title">{result.events_ingested} events imported · {result.alerts_generated} alerts</h2>
          <p className="muted">{result.rule_alerts_count} rule detections · {result.ml_alerts_count} ML anomalies
            {result.stats && ` · ${result.stats.format_detected} · ${result.stats.duplicates_dropped} duplicates skipped`}</p>
        </div>
        <div className="flex gap-2"><button className="secondary" onClick={() => onNavigate('logs')}>View logs</button>
          <button className="action" onClick={() => onNavigate('alerts')}>View alerts <ArrowRight size={16}/></button></div>
      </section>}
      <details className="panel p-5 text-sm">
        <summary className="font-medium">Supported formats and example headers</summary>
        <div className="mt-4 space-y-3 text-zinc-300 break-words">
          <p>Use UTF-8 text and dates like 2026-10-31 22:15:01. Unsupported dates can default to the import time.</p>
          <p>Windows event CSV (export the fields first, .evtx files cannot be read directly)</p>
          <code className="block break-all raw-data">TimeCreated,EventID,Computer,TargetUserName,IPAddress,ProcessName,CommandLine</code>
          <p>For a generic CSV or JSON object, use these field names. Event types include AUTH_FAILURE and AUTH_SUCCESS.</p>
          <code className="block break-all raw-data">timestamp,hostname,username,source_ip,destination_ip,event_type,status</code>
          <p>Linux .log or .txt files work best with traditional syslog timestamps and SSH or sudo entries. Yearless timestamps use the current year.</p>
          <p>Saved .pcap, .pcapng and .cap files have limited IPv4 support. Check parsed events in Logs before interpreting the result.</p>
        </div>
      </details>
    </div>
  );
}
