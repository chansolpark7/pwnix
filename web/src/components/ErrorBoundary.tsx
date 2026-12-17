// Keeps a render error inside the panel (or the app shell) that threw, instead of React
// unmounting the whole window and leaving it blank.
import { Component, type ErrorInfo, type ReactNode } from 'react';

interface Props { name: string; children?: ReactNode }
interface State { error: Error | null }

export class ErrorBoundary extends Component<Props, State> {
  state: State = { error: null };

  static getDerivedStateFromError(error: Error): State { return { error }; }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    console.error(`[${this.props.name}] render error:`, error, info.componentStack);
  }

  render(): ReactNode {
    const e = this.state.error;
    if (!e) return this.props.children;
    return (
      <div className="crash">
        <div className="crash-title">{this.props.name} hit an error and stopped drawing.</div>
        <pre className="crash-msg">{String(e.stack || e.message || e)}</pre>
        <button onClick={() => this.setState({ error: null })}>Try again</button>
      </div>
    );
  }
}
