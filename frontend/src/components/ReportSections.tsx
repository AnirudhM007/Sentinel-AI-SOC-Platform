import { ChevronRight, UserCheck } from 'lucide-react';
import type { IncidentReport } from '../types';
import { EventLine, eventLabel } from './EventLine';
import { SeverityBadge } from './SeverityBadge';

type ReportProps = { report: IncidentReport };

export function ReportSummary({ report }: ReportProps) {
  const assets = [
    ['Hosts', report.affected_assets?.hosts],
    ['Accounts', report.affected_assets?.users],
    ['IP addresses', report.affected_assets?.ips],
  ] as const;

  return (
    <div className="grid lg:grid-cols-[2fr_1fr] items-start gap-5">
      <section className="panel rows">
        <div className="p-5">
          <h2 className="section-title mb-2">Incident summary</h2>
          <p className="body-copy">{report.executive_summary}</p>
        </div>
        <div className="grid sm:grid-cols-2 gap-5 p-5">
          <div>
            <h3 className="font-medium mb-2">Likely cause</h3>
            <p className="body-copy">{report.root_cause_assessment}</p>
          </div>
          <div>
            <h3 className="font-medium mb-2">Potential impact</h3>
            <p className="body-copy">{report.potential_impact}</p>
          </div>
        </div>
        <details className="px-5 py-4">
          <summary className="disclosure font-medium">Method and limitations <ChevronRight size={16}/></summary>
          <p className="body-copy mt-3">{report.investigation_methodology}</p>
          <p className="body-copy mt-2">{report.investigation_limitations}</p>
        </details>
      </section>
      <aside className="panel p-5">
        <h2 className="section-title mb-4">Affected assets</h2>
        <dl className="space-y-3">
          {assets.map(([name, values]) => (
            <div key={name}>
              <dt className="muted">{name}</dt>
              <dd className="text-sm wrap-anywhere">{values?.join(', ') || 'None identified'}</dd>
            </div>
          ))}
          <div className="border-t border-white/10 pt-3">
            <dt className="muted">Validation</dt>
            <dd className="text-sm">{eventLabel(report.validation_status || 'Unavailable')}</dd>
          </div>
        </dl>
      </aside>
    </div>
  );
}

export function ReportTimeline({ report }: ReportProps) {
  const entries = report.event_timeline ?? [];
  return (
    <section className="panel p-5">
      <h2 className="section-title mb-5">Event timeline <span className="muted ml-2 font-normal">{entries.length} entries</span></h2>
      {!entries.length && <p className="muted">No events recorded in this report.</p>}
      <ol className="event-line">
        {entries.map((entry, index) => (
          <EventLine key={entry.event_id || index} timestamp={entry.timestamp}>
            <details>
              <summary className="disclosure hover:text-emerald-300">
                <span className="min-w-0">
                  <span className="flex flex-wrap items-center gap-3 mb-1">
                    <SeverityBadge severity={entry.severity}/>
                    <span className="text-zinc-400">{eventLabel(entry.event_type)}</span>
                  </span>
                  <span className="wrap-anywhere">{entry.summary}</span>
                </span>
                <ChevronRight size={16}/>
              </summary>
              <p className="metadata mt-3">{entry.event_id}</p>
              <pre className="raw-data mt-2">{entry.evidence}</pre>
            </details>
          </EventLine>
        ))}
      </ol>
    </section>
  );
}

export function TechniqueMappings({ report }: ReportProps) {
  const mappings = report.mitre_attack_mappings ?? [];
  if (!mappings.length) return <p className="panel p-5 muted">No MITRE ATT&CK techniques mapped.</p>;
  return (
    <section className="grid md:grid-cols-2 gap-4">
      {mappings.map(mapping => (
        <article key={mapping.technique_id} className="panel p-5 space-y-3 wrap-anywhere">
          <div className="flex flex-wrap gap-2 items-center justify-between">
            <span className="metadata">{mapping.technique_id} · {mapping.tactic}</span>
            <span className="text-sm">{Math.round(mapping.confidence * 100)}% confidence</span>
          </div>
          <h2 className="section-title">{mapping.technique_name}</h2>
          <p className="body-copy">{mapping.reason}</p>
          {!!mapping.supporting_evidence?.length && <details className="text-sm">
            <summary className="disclosure">Supporting evidence <ChevronRight size={16}/></summary>
            <ul className="list-disc pl-5 space-y-2 mt-3 body-copy">
              {mapping.supporting_evidence.map((evidence, index) => <li key={index}>{evidence}</li>)}
            </ul>
          </details>}
        </article>
      ))}
    </section>
  );
}

export function ThreatFindings({ report }: ReportProps) {
  const findings = report.threat_intelligence_findings ?? [];
  if (!findings.length) return <p className="panel p-5 muted">No threat intelligence findings recorded.</p>;
  return (
    <section className="grid md:grid-cols-2 gap-4">
      {findings.map((item, index) => (
        <article key={index} className="panel p-5 space-y-3 wrap-anywhere">
          <div className="flex flex-wrap gap-2 justify-between items-center">
            <h2 className="section-title">{item.indicator}</h2>
            <span className={item.is_malicious ? 'text-sm text-rose-300' : 'muted'}>
              {item.is_malicious ? 'Malicious' : 'Benign or unrated'}
            </span>
          </div>
          <p className="muted">
            {item.is_simulated ? 'Simulated feed' : 'Live feed'}{item.source && ' · ' + item.source}
            {' · Reputation score '}{item.reputation_score}/100
          </p>
          <p className="body-copy">{item.summary}</p>
          {item.details && <dl className="text-sm space-y-1">
            {Object.entries({Category: item.details.category, Network: item.details.isp, Country: item.details.country})
              .map(([label, value]) => value && (
                <div className="flex flex-wrap gap-2" key={label}><dt className="text-zinc-400">{label}</dt><dd>{value}</dd></div>
              ))}
          </dl>}
        </article>
      ))}
    </section>
  );
}

export function ResponseActions({ report }: ReportProps) {
  return (
    <section className="panel rows">
      <div className="p-5">
        <h2 className="section-title flex gap-2 items-center"><UserCheck size={16}/>Analyst approval required</h2>
        <p className="muted mt-1">These are recommendations only. Sentinel AI does not automatically change accounts, firewalls or systems.</p>
      </div>
      {report.recommended_remediation?.map(action => (
        <article key={action.action_id} className="p-5">
          <div className="flex flex-wrap items-center gap-3 mb-2">
            <SeverityBadge severity={action.priority}/><h3 className="font-medium wrap-anywhere">{action.title}</h3>
            <span className="metadata">{action.action_id}</span>
          </div>
          <p className="body-copy">{action.description}</p>
        </article>
      ))}
      {!report.recommended_remediation?.length && <p className="p-5 muted">No actions recommended.</p>}
    </section>
  );
}
