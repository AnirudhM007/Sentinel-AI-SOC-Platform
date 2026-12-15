import { ChevronRight } from 'lucide-react';
import type { InvestigationTraceStep } from '../types';
import { eventLabel } from './EventLine';

interface TerminalTraceProps {
  traces: InvestigationTraceStep[];
  isStreaming?: boolean;
}

export function TerminalTrace({ traces, isStreaming }: TerminalTraceProps) {
  if (!traces.length) return <p className="panel p-5 muted">No agent steps recorded for this case.</p>;

  return (
    <section className="panel rows">
      <header className="px-5 py-4 flex items-center gap-3">
        <h2 className="section-title">Agent activity</h2>
        <span className="muted">{isStreaming ? 'Live' : 'Saved steps'}</span>
      </header>
      {traces.map(step => (
        <details key={step.step_id}>
          <summary className="disclosure px-4 sm:px-5 py-4 hover:bg-white/5">
            <span className="metadata w-6 shrink-0">#{step.step_id}</span>
            <span className="flex-1 min-w-0 wrap-anywhere">
              <span className="block font-medium">{step.agent_name}</span>
              <span className="muted">{step.action}</span>
            </span>
            <span className="text-right text-xs">
              <span className={step.status === 'COMPLETED' ? 'text-zinc-300' : 'text-amber-200'}>{eventLabel(step.status)}</span>
              <time className="metadata block">{step.timestamp?.slice(11, 19)}</time>
            </span>
            <ChevronRight size={16}/>
          </summary>
          <div className="px-5 pb-5 sm:pl-14 space-y-3 body-copy">
            {step.thought && <div><h3 className="font-medium text-zinc-100">Agent notes</h3><p>{step.thought}</p></div>}
            {step.findings_summary && <div><h3 className="font-medium text-zinc-100">Findings</h3><p>{step.findings_summary}</p></div>}
            {step.tool_name && <p>Tool · <code>{step.tool_name}</code></p>}
            {step.tool_output && Object.keys(step.tool_output).length > 0 && (
              <details>
                <summary>Tool output</summary>
                <pre className="raw-data mt-2 max-h-72 overflow-auto">{JSON.stringify(step.tool_output, null, 2)}</pre>
              </details>
            )}
          </div>
        </details>
      ))}
    </section>
  );
}
