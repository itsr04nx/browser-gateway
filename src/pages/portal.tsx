import { createRoot } from 'react-dom/client';
import { flushSync } from 'react-dom';
import App from '../App';
import fragmentHtml from './portal.fragment.html?raw';
import { initPortal } from './portal.legacy';

// flushSync + immediate init matches the legacy end-of-body script:
// DOM exists and handlers/data load before DOMContentLoaded.
flushSync(() => {
  createRoot(document.getElementById('root')!).render(<App fragmentHtml={fragmentHtml} />);
});
initPortal();
