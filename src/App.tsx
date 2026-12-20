const plannedAreas = [
  "Password vault",
  "Secure notes",
  "Clipboard vault",
  "Browser integration",
  "Developer secrets",
];

export default function App() {
  return (
    <main className="shell">
      <header className="topbar">
        <div className="brand-mark" aria-hidden="true">M</div>
        <div>
          <p className="eyebrow">LOCAL-FIRST SECURITY</p>
          <h1>MasterKey</h1>
        </div>
        <span className="status">Development scaffold</span>
      </header>

      <section className="hero">
        <p className="eyebrow">YOUR SECRETS. YOUR VAULT. YOUR CONTROL.</p>
        <h2>A safer home for your digital keys.</h2>
        <p className="intro">
          MasterKey is being built as a local-first password and secrets
          manager, with encrypted clipboard management as a core feature.
        </p>
        <div className="notice" role="status">
          <strong>Not ready for real credentials.</strong>
          <span>
            This is an early interface scaffold. Vault encryption,
            authentication, clipboard capture, and autofill are not implemented.
          </span>
        </div>
      </section>

      <section className="area-section" aria-labelledby="areas-title">
        <div className="section-heading">
          <div>
            <p className="eyebrow">THE ROADMAP</p>
            <h3 id="areas-title">One vault. Multiple capabilities.</h3>
          </div>
          <span className="count">0 features implemented</span>
        </div>
        <div className="areas">
          {plannedAreas.map((area, index) => (
            <article className="area-card" key={area}>
              <span className="area-number">{String(index + 1).padStart(2, "0")}</span>
              <h4>{area}</h4>
              <p>Planned</p>
            </article>
          ))}
        </div>
      </section>

      <footer>
        <span>MasterKey 1.0.0 · Early development</span>
        <span>Offline-first by design</span>
      </footer>
    </main>
  );
}
