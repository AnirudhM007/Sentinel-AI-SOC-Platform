export const severityColors: Record<string, string> = {
  CRITICAL: 'text-rose-300', HIGH: 'text-orange-300', MEDIUM: 'text-amber-200',
  LOW: 'text-sky-300', INFORMATIONAL: 'text-zinc-400',
};

export function SeverityBadge({ severity, size = 'sm', className = '' }: {
  severity: string; size?: 'sm' | 'md'; className?: string;
}) {
  const level = (severity || 'INFORMATIONAL').toUpperCase();
  return (
    <span className={`inline-flex items-center gap-2 font-medium normal-case tracking-normal ${severityColors[level] ?? 'text-zinc-300'} ${size === 'md' ? 'text-sm' : 'text-xs'} ${className}`}>
      <span className="size-1.5 bg-current rounded-full shrink-0" />
      {level[0] + level.slice(1).toLowerCase()}
    </span>
  );
}
