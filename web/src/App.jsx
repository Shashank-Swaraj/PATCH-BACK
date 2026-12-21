import { useEffect, useState } from 'react';
import Header from './components/Header.jsx';
import Playground from './pages/Playground.jsx';
import Benchmark from './pages/Benchmark.jsx';
import HowItWorks from './pages/HowItWorks.jsx';
import { REPO_URL } from './lib/links.js';

const ROUTES = {
  playground: { title: 'Playground', Page: Playground },
  benchmark: { title: 'Benchmark', Page: Benchmark },
  'how-it-works': { title: 'How it works', Page: HowItWorks },
};

/** Hash routes (#/benchmark) work on static hosting without server rewrites. */
function routeFromHash() {
  const name = window.location.hash.replace(/^#\/?/, '');
  return Object.hasOwn(ROUTES, name) ? name : 'playground';
}

export default function App() {
  const [route, setRoute] = useState(routeFromHash);
  const [caseToOpen, setCaseToOpen] = useState(null);

  useEffect(() => {
    const onHashChange = () => setRoute(routeFromHash());
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  useEffect(() => {
    document.title = `${ROUTES[route].title} · PATCHBACK`;
    window.scrollTo(0, 0);
  }, [route]);

  const openInPlayground = (benchmarkCase) => {
    setCaseToOpen(benchmarkCase);
    window.location.hash = '#/';
  };

  return (
    <>
      <a className="skip-link" href="#main">
        Skip to content
      </a>
      <Header route={route} />
      <main id="main" tabIndex={-1}>
        {route === 'playground' && <Playground caseToOpen={caseToOpen} onCaseOpened={() => setCaseToOpen(null)} />}
        {route === 'benchmark' && <Benchmark onOpen={openInPlayground} />}
        {route === 'how-it-works' && <HowItWorks />}
      </main>
      <footer className="footer">
        <span>
          PATCHBACK · Apache-2.0 · Analysis runs in your browser; no code leaves this page.
        </span>
        <a href={REPO_URL}>Source on GitHub</a>
      </footer>
    </>
  );
}
