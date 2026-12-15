import type { ReactNode } from 'react';

export function eventLabel(value: string) {
  const label = value.replaceAll('_', ' ').toLowerCase();
  return label.charAt(0).toUpperCase() + label.slice(1);
}

// Keep the time as recorded. Imported timestamps may have no timezone.
export function EventLine({ timestamp, children }: { timestamp: string; children: ReactNode }) {
  return (
    <li>
      <time title={timestamp}>
        {timestamp ? <>
          <span className="text-zinc-200 text-sm">{timestamp.slice(11, 19)}</span>
          <span>{timestamp.slice(0, 10)}</span>
        </> : 'Time unknown'}
      </time>
      <div>{children}</div>
    </li>
  );
}
