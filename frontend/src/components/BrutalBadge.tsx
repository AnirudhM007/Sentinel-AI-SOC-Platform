import React from 'react';

interface BrutalBadgeProps {
  children: React.ReactNode;
  color?: 'lime' | 'cyan' | 'amber' | 'coral' | 'purple' | 'slate' | 'white';
  className?: string;
  size?: 'sm' | 'md';
}

export const BrutalBadge: React.FC<BrutalBadgeProps> = ({
  children,
  color = 'lime',
  className = '',
  size = 'sm',
}) => {
  const tones = {
    lime: 'text-emerald-300', cyan: 'text-sky-300', amber: 'text-amber-200',
    coral: 'text-rose-300', purple: 'text-violet-300', slate: 'text-zinc-300', white: 'text-white',
  };
  return (
    <span className={`inline-flex px-2 py-1 rounded-md font-sans font-medium bg-white/5 ${tones[color]} ${size === 'sm' ? 'text-xs' : 'text-sm'} ${className}`}>
      {children}
    </span>
  );
};
