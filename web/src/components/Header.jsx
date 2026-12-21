import { REPO_URL } from '../lib/links.js';

const NAV = [
  { route: 'playground', href: '#/', label: 'Playground' },
  { route: 'benchmark', href: '#/benchmark', label: 'Benchmark' },
  { route: 'how-it-works', href: '#/how-it-works', label: 'How it works' },
];

export function Logo() {
  return (
    <svg className="logo" viewBox="0 0 32 32" aria-hidden="true">
      <path d="M16 2 4 7v8c0 7.5 5.1 13.3 12 15 6.9-1.7 12-7.5 12-15V7z" />
      <path className="logo-check" d="m10 16 4 4 8-8" />
    </svg>
  );
}

export default function Header({ route }) {
  return (
    <header className="topbar">
      <a className="brand" href="#/" aria-label="PATCHBACK home">
        <Logo />
        <span className="brand-name">PATCHBACK</span>
        <span className="brand-tag">security regression gate</span>
      </a>
      <nav aria-label="Main">
        {NAV.map((item) => (
          <a key={item.route} href={item.href} className="nav-link" aria-current={route === item.route ? 'page' : undefined}>
            {item.label}
          </a>
        ))}
        <a className="nav-link nav-github" href={REPO_URL}>
          GitHub
        </a>
      </nav>
    </header>
  );
}
