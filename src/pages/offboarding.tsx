import { createRoot } from 'react-dom/client';
import { flushSync } from 'react-dom';
import App from '../App';
import fragmentHtml from './offboarding.fragment.html?raw';
import { initOffboarding } from './offboarding.legacy';

// flushSync + immediate init matches the legacy end-of-body script:
// DOM exists and handlers/data load before DOMContentLoaded.
flushSync(() => {
  createRoot(document.getElementById('root')!).render(<App fragmentHtml={fragmentHtml} />);
});
initOffboarding();
