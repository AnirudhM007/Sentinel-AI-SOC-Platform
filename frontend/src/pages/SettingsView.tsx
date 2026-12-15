import { useEffect, useState, type FC } from 'react';
import { apiClient } from '../api/client';
import { AppSettings } from '../types';
import { Save } from 'lucide-react';

function KeyField({ label, configured, value, onChange }: {
  label: string; configured: boolean; value: string; onChange: (value: string) => void;
}) {
  return (
    <label className="block text-sm">
      <span className="flex gap-2 flex-wrap justify-between items-center">
        {label} API key
        <span className="text-xs text-zinc-400">{configured ? 'Configured' : 'Not set'}</span>
      </span>
      <input type="password" autoComplete="new-password" className="field w-full mt-2"
        placeholder={configured ? 'Leave blank to keep current key' : 'Enter key'}
        value={value} onChange={e => onChange(e.target.value)}/>
    </label>
  );
}

interface SettingsViewProps {
  onSettingsUpdated: () => void;
}

export const SettingsView: FC<SettingsViewProps> = ({ onSettingsUpdated }) => {
  const [settings, setSettings] = useState<AppSettings | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [saving, setSaving] = useState(false);
  const [savedSuccess, setSavedSuccess] = useState(false);

  // Form inputs
  const [mockMode, setMockMode] = useState(true);
  const [llmProvider, setLlmProvider] = useState('mock');
  const [openaiModel, setOpenaiModel] = useState('gpt-4o-mini');
  const [openaiApiKey, setOpenaiApiKey] = useState('');
  const [abuseipdbApiKey, setAbuseipdbApiKey] = useState('');
  const [virustotalApiKey, setVirustotalApiKey] = useState('');
  const [bruteForceThreshold, setBruteForceThreshold] = useState(5);
  const [timeWindowMinutes, setTimeWindowMinutes] = useState(15);

  const fetchSettings = async () => {
    try {
      setLoading(true);
      setError('');
      const data = await apiClient.getSettings();
      setSettings(data);
      setMockMode(data.mock_mode);
      setLlmProvider(data.llm_provider);
      setOpenaiModel(data.openai_model);
      setBruteForceThreshold(data.brute_force_threshold);
      setTimeWindowMinutes(data.time_window_minutes);
    } catch (err) {
      setError('Couldn’t load settings. Check the backend connection.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchSettings();
  }, []);

  const handleSave = async () => {
    try {
      setSaving(true);
      setError('');
      setSavedSuccess(false);
      const updatePayload: Record<string, any> = {
        mock_mode: mockMode,
        llm_provider: llmProvider,
        openai_model: openaiModel,
        brute_force_threshold: Number(bruteForceThreshold),
        time_window_minutes: Number(timeWindowMinutes),
      };
      if (openaiApiKey.trim()) updatePayload.openai_api_key = openaiApiKey.trim();
      if (abuseipdbApiKey.trim()) updatePayload.abuseipdb_api_key = abuseipdbApiKey.trim();
      if (virustotalApiKey.trim()) updatePayload.virustotal_api_key = virustotalApiKey.trim();

      const res = await apiClient.updateSettings(updatePayload);
      setSettings(res.settings);
      setOpenaiApiKey('');
      setAbuseipdbApiKey('');
      setVirustotalApiKey('');
      setSavedSuccess(true);
      onSettingsUpdated();
      setTimeout(() => setSavedSuccess(false), 3000);
    } catch (err) {
      setError('Couldn’t save your settings. Please try again.');
    } finally {
      setSaving(false);
    }
  };

  if (loading) return <p role="status" className="muted">Loading settings…</p>;
  if (!settings) return <div className="notice" role="alert">{error} <button className="subtle" onClick={fetchSettings}>Retry</button></div>;

  return (
    <div className="space-y-6">
      <h1 className="page-title">Settings</h1>
      {settings.read_only && <p className="muted">The deployment owner manages these settings.</p>}
      <fieldset disabled={saving || settings.read_only} className="grid md:grid-cols-2 gap-5 min-w-0">
        <section className="panel p-5 space-y-4">
          <h2 className="section-title">Investigation reasoning</h2>
          <div className="tabs" role="group" aria-label="Reasoning provider">
            <button aria-pressed={mockMode} onClick={() => { setMockMode(true); setLlmProvider('mock'); }}>Local mock</button>
            <button aria-pressed={!mockMode} onClick={() => { setMockMode(false); setLlmProvider('openai'); }}>OpenAI</button>
          </div>
          <p className="muted">{mockMode ? 'Local reasoning uses no API credits.' : 'OpenAI reasoning uses your API key.'}</p>
          <label className="text-sm block">OpenAI model
            <select className="field w-full mt-2 disabled:opacity-60" value={openaiModel} disabled={mockMode}
              onChange={e => setOpenaiModel(e.target.value)}>
              <option value="gpt-4o-mini">gpt-4o-mini</option>
              <option value="gpt-4o">gpt-4o</option>
              <option value="gpt-3.5-turbo">gpt-3.5-turbo</option>
            </select>
          </label>
          <KeyField label="OpenAI" configured={settings.has_openai_key} value={openaiApiKey} onChange={setOpenaiApiKey}/>
        </section>
        <section className="panel p-5 space-y-4">
          <h2 className="section-title">Threat intelligence</h2>
          <p className="muted">Add optional keys for live lookups. Without keys, Sentinel AI uses simulated threat data.</p>
          <KeyField label="AbuseIPDB" configured={settings.has_abuseipdb_key} value={abuseipdbApiKey} onChange={setAbuseipdbApiKey}/>
          <KeyField label="VirusTotal" configured={settings.has_virustotal_key} value={virustotalApiKey} onChange={setVirustotalApiKey}/>
        </section>
        <section className="panel p-5 md:col-span-2">
          <h2 className="section-title mb-4">Detection thresholds</h2>
          <div className="grid md:grid-cols-2 gap-6 text-sm">
            <label>
              <span className="flex flex-wrap justify-between gap-2">Failed logins <span>{bruteForceThreshold} attempts</span></span>
              <input type="range" min="2" max="20" value={bruteForceThreshold}
                onChange={e => setBruteForceThreshold(Number(e.target.value))} className="mt-3 w-full accent-emerald-300"/>
            </label>
            <label>
              <span className="flex flex-wrap justify-between gap-2">Time window <span>{timeWindowMinutes} minutes</span></span>
              <input type="range" min="5" max="60" value={timeWindowMinutes}
                onChange={e => setTimeWindowMinutes(Number(e.target.value))} className="mt-3 w-full accent-emerald-300"/>
            </label>
          </div>
        </section>
      </fieldset>
      <div className="flex flex-wrap items-center justify-end gap-4">
        {error && <p className="text-amber-200 text-sm" role="alert">{error}</p>}
        {savedSuccess && <p className="muted" role="status">Settings saved</p>}
        <button className="action" onClick={handleSave} disabled={saving || settings.read_only}><Save size={16}/>{saving ? 'Saving…' : 'Save changes'}</button>
      </div>
    </div>
  );
};
