import { useState } from 'react';
import { ArrowRight, ArrowUpRight, Braces, FileText, Monitor, Network, Play, Terminal } from 'lucide-react';
import './landing.css';

const project = 'https://github.com/AnirudhM007/Sentinel-AI-SOC-Platform';
const inputs = [
  { icon: Terminal, label: 'Linux auth logs' },
  { icon: Monitor, label: 'Windows event CSV' },
  { icon: Braces, label: 'JSON & CSV' },
  { icon: Network, label: 'Packet captures' },
];

// Read-only excerpts from scenario_1_ssh_bruteforce.log. The preview never loads a case into the database.
const steps = [
  {
    name: 'Read the logs',
    copy: 'Sentinel extracts the time, host, user and source address from each log entry.',
    heading: 'Authentication log',
    rows: [
      ['22:15:01', 'Failed login', 'admin'],
      ['22:15:03', 'Failed login', 'admin'],
      ['22:15:05', 'Failed login', 'root'],
      ['22:15:08', 'Failed login', 'test'],
    ],
    note: 'First 4 of 14 events on srv-edge-01',
  },
  {
    name: 'Inspect the alert',
    copy: 'Detection rules flag repeated failures. Isolation Forest also checks for unusual host activity.',
    heading: 'Repeated SSH login attempts',
    rows: [
      ['22:15:01', 'First failed login', 'admin'],
      ['22:15:22', 'New account targeted', 'ubuntu'],
      ['22:15:35', '11th failed login', 'ubuntu'],
      ['22:15:42', 'Successful login', 'ubuntu'],
    ],
    note: 'All 12 login attempts came from 198.51.100.45',
  },
  {
    name: 'Review the incident',
    copy: 'Follow the event timeline, check the evidence and export your findings as PDF or JSON.',
    heading: 'Incident brief',
    rows: [
      ['22:15:35', 'Last failed attempt', 'SSH'],
      ['22:15:42', 'Login accepted', 'SSH'],
      ['22:15:43', 'New session', 'ubuntu'],
      ['22:15:50', 'Elevated command', 'sudo'],
    ],
    note: 'Review whether the login and subsequent sudo activity were authorized.',
  },
];

function Walkthrough() {
  const [index, setIndex] = useState(0);
  const step = steps[index];
  return (
    <section className="home-wrap walkthrough" id="demo" aria-labelledby="case-heading">
      <div>
        <p className="home-kicker">Interactive demo</p>
        <h2 id="case-heading">Inside an SSH alert</h2>
        <p className="home-copy">Eleven failed logins. Then a success. Follow a simulated case from the first event to the incident report.</p>
        <div className="case-steps" aria-label="Investigation steps" role="group">
          {steps.map((item, i) => (
            <button key={item.name} aria-pressed={i === index} onClick={() => setIndex(i)} aria-controls="case-detail">
              <span>0{i + 1}</span>{item.name}<ArrowRight size={16}/>
            </button>
          ))}
        </div>
      </div>
      <div id="case-detail" className="case-detail" aria-live="polite">
        <div className="case-header"><FileText size={16}/>SSH authentication <span>Sample data</span></div>
        <div className="case-content">
          <h3>{step.heading}</h3>
          <p className="home-copy">{step.copy}</p>
          <ol>
            {step.rows.map(([time, action, entity]) => (
              <li key={time}><time>{time}</time><span>{action}</span><code>{entity}</code></li>
            ))}
          </ol>
          <p className="case-note">{step.note}</p>
          {index < steps.length - 1
            ? <button className="home-link" onClick={() => setIndex(index + 1)}>Next step <ArrowRight size={16}/></button>
            : <a className="home-link" href="/dashboard?open=scenarios">Try a sample in the app <ArrowRight size={16}/></a>}
        </div>
      </div>
    </section>
  );
}

export default function LandingPage() {
  return (
    <div className="home" id="top">
      <header className="home-wrap home-header">
        <a className="home-brand" href="#top"><img src="/sentinel.svg" width="36" height="36" alt=""/>Sentinel AI</a>
        <nav aria-label="Site">
          <a href="#demo">How it works</a>
          <a href={project} target="_blank" rel="noreferrer">GitHub <ArrowUpRight size={15}/></a>
        </nav>
        <a className="home-console" href="/dashboard">Open dashboard <ArrowUpRight size={16}/></a>
      </header>
      <main>
        <section className="home-wrap home-hero">
          <div className="home-intro">
            <p className="home-kicker">Security operations platform</p>
            <h1>Trace every alert<br/><span>to its source.</span></h1>
            <p className="home-copy">Sentinel AI flags unusual activity in your logs, connects related events and turns the evidence into an incident report.</p>
            <div className="home-actions">
              <a className="home-primary" href="/dashboard">Open dashboard <ArrowRight size={18}/></a>
              <a className="home-secondary" href="#demo"><Play size={16}/> Explore demo</a>
            </div>
          </div>
          <div className="home-art" aria-hidden="true">
            <img alt="" src="/sentinel-globe.webp" fetchPriority="high" width="1400" height="1400"
              srcSet="/sentinel-globe-small.webp 840w, /sentinel-globe.webp 1400w"
              sizes="(max-width: 780px) min(100vw, 480px), min(56vw, 788px)"/>
          </div>
        </section>
        <section className="home-wrap home-inputs" aria-label="Supported imports">
          <h2>Supported inputs</h2>
          <ul>{inputs.map(({ icon: Icon, label }) => (
            <li key={label}><Icon size={22}/>{label}</li>
          ))}</ul>
        </section>
        <Walkthrough/>
      </main>
      <footer className="home-wrap home-footer">
        <a href="#top" className="home-brand"><img src="/sentinel.svg" width="24" height="24" alt=""/>Sentinel AI</a>
        <a href={project} target="_blank" rel="noreferrer">Source code <ArrowUpRight size={16}/></a>
        <a href="/dashboard?open=scenarios">Import & demos <ArrowUpRight size={16}/></a>
      </footer>
    </div>
  );
}
