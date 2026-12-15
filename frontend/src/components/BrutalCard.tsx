import React from 'react';

interface BrutalCardProps {
  children: React.ReactNode;
  className?: string;
  headerTitle?: string;
  headerBadge?: string;
  headerColor?: 'lime' | 'cyan' | 'amber' | 'coral' | 'purple' | 'slate' | 'default';
  action?: React.ReactNode;
}

export const BrutalCard: React.FC<BrutalCardProps> = ({
  children,
  className = '',
  headerTitle,
  headerBadge,
  action,
}) => (
  <section className={`panel overflow-hidden ${className}`}>
    {headerTitle && (
      <div className="px-4 sm:px-5 py-3.5 border-b border-white/10 flex flex-wrap gap-2 items-center justify-between">
        <h2 className="section-title font-sans">{headerTitle}</h2>
        {headerBadge && <span className="font-sans text-xs text-zinc-400">{headerBadge}</span>}
        {action}
      </div>
    )}
    <div className="p-4 sm:p-5">{children}</div>
  </section>
);
