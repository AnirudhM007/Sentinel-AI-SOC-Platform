import { useEffect, useRef, type ReactNode } from 'react';
import { X } from 'lucide-react';

interface InspectorDialogProps {
  title: string;
  metadata: ReactNode;
  children: ReactNode;
  action?: ReactNode;
  dismiss: () => void;
}

export function InspectorDialog({ title, metadata, children, action, dismiss }: InspectorDialogProps) {
  const dialog = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const element = dialog.current!;
    element.showModal();
    return () => element.close();
  }, []);

  return (
    <dialog ref={dialog} aria-labelledby="inspect-title" onCancel={dismiss}
      onClick={event => { if (event.target === event.currentTarget) dismiss(); }}
      className="m-auto w-[min(720px,94vw)] rounded-xl bg-surface text-zinc-100 border border-white/10 backdrop:bg-black/70">
      <div className="flex flex-col max-h-[88dvh]">
        <header className="flex gap-3 items-start justify-between px-4 sm:px-6 py-4 border-b border-white/10">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-3 text-xs text-zinc-400">{metadata}</div>
            <h2 id="inspect-title" className="mt-2 text-lg font-semibold wrap-anywhere">{title}</h2>
          </div>
          <button className="secondary px-2" aria-label="Close inspection" onClick={dismiss}><X size={16}/></button>
        </header>
        <div className="overflow-y-auto overscroll-contain px-4 sm:px-6 py-5 space-y-6">
          {children}
        </div>
        <footer className="border-t border-white/10 px-4 sm:px-6 py-4 flex flex-wrap items-center justify-end gap-2">
          <button className="secondary" onClick={dismiss}>Close</button>
          {action}
        </footer>
      </div>
    </dialog>
  );
}
