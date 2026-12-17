import { createRoot } from 'react-dom/client';
import 'dockview/dist/styles/dockview.css';
import './styles.css';
import { initToken } from './api';
import App from './App';
import { ErrorBoundary } from './components/ErrorBoundary';

initToken();
createRoot(document.getElementById('root')!).render(<ErrorBoundary name="Pwnix Analyzer"><App /></ErrorBoundary>);
