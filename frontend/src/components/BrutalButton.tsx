import React from 'react';

interface BrutalButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: 'lime' | 'cyan' | 'amber' | 'coral' | 'purple' | 'slate' | 'white';
  size?: 'sm' | 'md' | 'lg';
  loading?: boolean;
  icon?: React.ReactNode;
}

export const BrutalButton: React.FC<BrutalButtonProps> = ({
  children,
  variant = 'lime',
  size = 'md',
  loading = false,
  icon,
  className = '',
  disabled,
  ...props
}) => {
  return (
    <button {...props} disabled={disabled || loading} aria-busy={loading}
      className={`${variant === 'lime' ? 'action' : 'secondary'} ${size === 'sm' ? 'py-1.5' : ''} ${className}`}>
      {loading ? 'Working…' : <>{icon}{children}</>}
    </button>
  );
};
