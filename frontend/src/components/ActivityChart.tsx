import { BarChart, Bar, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import type { DashboardSummary } from '../types';

export default function ActivityChart({ data }: { data: DashboardSummary['event_activity_chart'] }) {
  return (
    <div className="min-w-0">
      <p className="muted mb-2">Events by time of day · up to 12 time slots from the first 150 events</p>
      <ResponsiveContainer width="100%" height={165}>
        <BarChart data={data}>
          <XAxis dataKey="time" fontSize={12} tick={{fill: '#a1a1aa'}}/><YAxis allowDecimals={false} width={32} fontSize={12} tick={{fill: '#a1a1aa'}}/>
          <Tooltip contentStyle={{ background: '#202123', border: '1px solid #444' }} cursor={false}/>
          <Bar dataKey="auth_failures" name="Failed logins" fill="#fda58d" isAnimationActive={false} maxBarSize={36} radius={[4,4,0,0]}/>
          <Bar dataKey="normal" name="Other events" fill="#6ee7b7" isAnimationActive={false} maxBarSize={36} radius={[4,4,0,0]}/>
        </BarChart>
      </ResponsiveContainer>
      <div className="flex justify-center flex-wrap gap-4 text-xs text-zinc-300">
        <span><span className="inline-block size-2 bg-[#fda58d] mr-2 rounded-sm"/>Failed logins</span>
        <span><span className="inline-block size-2 bg-[#6ee7b7] mr-2 rounded-sm"/>Other events</span>
      </div>
    </div>
  );
}
