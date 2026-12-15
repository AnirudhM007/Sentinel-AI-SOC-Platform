import React from 'react';

interface Props {
  children: React.ReactNode;
}

interface State {
  hasError: boolean;
  error: Error | null;
}

export class ErrorBoundary extends React.Component<Props, State> {
  constructor(props: Props) {
    super(props);
    this.state = { hasError: false, error: null };
  }

  static getDerivedStateFromError(error: Error): State {
    return { hasError: true, error };
  }

  componentDidCatch(error: Error, errorInfo: React.ErrorInfo) {
    console.error('ErrorBoundary caught an error:', error, errorInfo);
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="panel max-w-2xl mx-auto mt-8 p-6 space-y-4">
          <h1 className="section-title">Sentinel AI couldn’t display this page</h1>
          <p className="body-copy">{this.state.error?.name} · {this.state.error?.message}</p>
          <details className="muted">
            <summary>Error details</summary>
            <pre className="raw-data mt-3">{this.state.error?.stack}</pre>
          </details>
          <button onClick={() => window.location.reload()} className="action">Reload page</button>
        </div>
      );
    }

    return this.props.children;
  }
}
