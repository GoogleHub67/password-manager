import { useMemo, useState, type FormEvent } from "react";

type Section = "Dashboard" | "Vault" | "Secure Notes" | "Clipboard" | "Generator" | "Settings";
type Entry = { id: number; title: string; username: string; website: string; category: string; updated: string };
const initialEntries: Entry[] = [
  { id: 1, title: "Example email", username: "alex@example.test", website: "mail.example.test", category: "Login", updated: "Today" },
  { id: 2, title: "Example Git account", username: "demo-user", website: "git.example.test", category: "Login", updated: "Yesterday" },
  { id: 3, title: "Home Wi-Fi", username: "demo-network", website: "Local network", category: "Wi-Fi", updated: "Last week" },
  { id: 4, title: "Example software licence", username: "DEMO-LICENSE", website: "Offline", category: "Licence", updated: "Last week" },
];
const sections: Section[] = ["Dashboard", "Vault", "Secure Notes", "Clipboard", "Generator", "Settings"];

export default function App() {
  const [section, setSection] = useState<Section>("Dashboard");
  const [entries, setEntries] = useState<Entry[]>(initialEntries);
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState("All");
  const [showAdd, setShowAdd] = useState(false);
  const [selected, setSelected] = useState<Entry | null>(null);
  const [title, setTitle] = useState("");
  const [username, setUsername] = useState("");
  const [website, setWebsite] = useState("");
  const [category, setCategory] = useState("Login");
  const [copied, setCopied] = useState(false);
  const [length, setLength] = useState(20);
  const [generated, setGenerated] = useState("");
  const [autoLock, setAutoLock] = useState(true);
  const [launchAtLogin, setLaunchAtLogin] = useState(false);
  const [appearance, setAppearance] = useState("Dark");

  const filtered = useMemo(() => entries.filter((entry) => {
    const matchesQuery = [entry.title, entry.username, entry.website, entry.category].join(" ").toLowerCase().includes(query.toLowerCase());
    return matchesQuery && (filter === "All" || entry.category === filter);
  }), [entries, query, filter]);

  function addEntry(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!title.trim()) return;
    setEntries((current) => [{ id: Date.now(), title: title.trim(), username: username.trim() || "Not specified", website: website.trim() || "Not specified", category, updated: "Just now" }, ...current]);
    setTitle(""); setUsername(""); setWebsite(""); setCategory("Login"); setShowAdd(false); setSection("Vault");
  }

  function makePassword() {
    const chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*+-=?";
    const values = new Uint32Array(length);
    crypto.getRandomValues(values);
    setGenerated(Array.from(values, (value) => chars[value % chars.length]).join(""));
  }

  async function copyGenerated() {
    if (!generated) return;
    try { await navigator.clipboard.writeText(generated); setCopied(true); window.setTimeout(() => setCopied(false), 1600); }
    catch { setCopied(false); }
  }

  function navigate(next: Section) { setSection(next); setSelected(null); setQuery(""); setFilter("All"); }

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand"><div className="brand-mark">M</div><div><strong>MasterKey</strong><small>PERSONAL VAULT</small></div></div>
        <button className="primary-button sidebar-add" onClick={() => setShowAdd(true)}>＋ <span>New item</span></button>
        <p className="nav-label">WORKSPACE</p>
        <nav aria-label="Main navigation">
          {sections.map((item) => <button key={item} className={section === item ? "nav-item active" : "nav-item"} onClick={() => navigate(item)}><span className="nav-icon">{({ Dashboard: "▦", Vault: "▣", "Secure Notes": "▤", Clipboard: "▧", Generator: "✳", Settings: "⚙" } as Record<Section, string>)[item]}</span>{item}{item === "Vault" && <span className="nav-count">{entries.length}</span>}</button>)}
        </nav>
        <div className="sidebar-bottom"><div className="local-pill"><span className="status-dot" /> Local demo mode</div><small>MasterKey 1.0.0 · UI preview</small></div>
      </aside>

      <main className="main-area">
        <header className="topbar"><div className="breadcrumbs">MasterKey <span>/</span> <strong>{section}</strong></div><div className="top-actions"><span className="demo-badge">DEMO DATA</span><div className="avatar">A</div></div></header>
        <div className="page-content">
          <div className="safety-banner"><span>ⓘ</span><div><strong>Interface preview only</strong><p>Entries on this screen are temporary demo data. Do not enter real passwords or sensitive information.</p></div></div>

          {section === "Dashboard" && <><div className="page-heading"><div><p className="eyebrow">YOUR PERSONAL SPACE</p><h1>Good day.</h1><p className="subheading">A quick overview of your demo vault.</p></div><button className="primary-button" onClick={() => setShowAdd(true)}>＋ Add an item</button></div>
            <div className="stats-grid"><div className="stat-card"><span className="stat-icon purple">▣</span><span className="stat-label">Vault items</span><strong>{entries.length}</strong><small>Demo entries</small></div><div className="stat-card"><span className="stat-icon blue">▤</span><span className="stat-label">Secure notes</span><strong>0</strong><small>Not connected yet</small></div><div className="stat-card"><span className="stat-icon green">▧</span><span className="stat-label">Clipboard</span><strong>0</strong><small>Monitoring disabled</small></div><div className="stat-card"><span className="stat-icon amber">✳</span><span className="stat-label">Security score</span><strong>—</strong><small>Not assessed</small></div></div>
            <div className="dashboard-grid"><section className="panel recent-panel"><div className="panel-heading"><div><h2>Recently added</h2><p>Your latest demo entries</p></div><button className="text-button" onClick={() => navigate("Vault")}>View vault →</button></div>{entries.slice(0,4).map((entry) => <button className="entry-row" key={entry.id} onClick={() => setSelected(entry)}><span className="entry-symbol">{entry.category === "Wi-Fi" ? "⌁" : entry.category === "Licence" ? "◇" : "◎"}</span><span className="entry-main"><strong>{entry.title}</strong><small>{entry.username}</small></span><span className="entry-date">{entry.updated}</span><span className="row-chevron">›</span></button>)}</section>
              <section className="panel quick-panel"><div className="panel-heading"><div><h2>Quick actions</h2><p>Common tasks</p></div></div><button className="quick-action" onClick={() => setShowAdd(true)}><span className="quick-icon">＋</span><span><strong>Create an item</strong><small>Add a demo vault entry</small></span><b>→</b></button><button className="quick-action" onClick={() => navigate("Generator")}><span className="quick-icon">✳</span><span><strong>Password generator</strong><small>Generate a sample password</small></span><b>→</b></button><button className="quick-action" onClick={() => navigate("Clipboard")}><span className="quick-icon">▧</span><span><strong>Clipboard manager</strong><small>Preview planned controls</small></span><b>→</b></button></section></div>
          </>}

          {section === "Vault" && <><div className="page-heading"><div><p className="eyebrow">YOUR COLLECTION</p><h1>Vault</h1><p className="subheading">Browse and organise your demo entries.</p></div><button className="primary-button" onClick={() => setShowAdd(true)}>＋ Add an item</button></div><section className="panel vault-panel"><div className="vault-toolbar"><div className="search-box"><span>⌕</span><input aria-label="Search vault" placeholder="Search items..." value={query} onChange={(e) => setQuery(e.target.value)} /></div><select aria-label="Filter by category" value={filter} onChange={(e) => setFilter(e.target.value)}><option>All</option><option>Login</option><option>Wi-Fi</option><option>Licence</option><option>Note</option></select></div><div className="table-head"><span>NAME</span><span>USERNAME / LABEL</span><span>CATEGORY</span><span>UPDATED</span></div>{filtered.length ? filtered.map((entry) => <button className="vault-row" key={entry.id} onClick={() => setSelected(entry)}><span className="entry-main"><strong>{entry.title}</strong><small>{entry.website}</small></span><span>{entry.username}</span><span><i className="category-tag">{entry.category}</i></span><span className="entry-date">{entry.updated}</span></button>) : <div className="empty-state"><strong>No matching items</strong><p>Try another search or category.</p></div>}</section></>}

          {section === "Secure Notes" && <><div className="page-heading"><div><p className="eyebrow">PRIVATE INFORMATION</p><h1>Secure Notes</h1><p className="subheading">A dedicated home for notes, once encrypted storage is implemented.</p></div><button className="primary-button" onClick={() => { setCategory("Note"); setShowAdd(true); }}>＋ New note</button></div><div className="feature-empty"><span className="feature-icon">▤</span><h2>No secure notes yet</h2><p>The notes interface is ready to be connected. Actual secure-note encryption and master-password reauthentication are not implemented, so this preview does not store note contents.</p><button className="secondary-button" onClick={() => navigate("Vault")}>Browse demo vault</button></div></>}

          {section === "Clipboard" && <><div className="page-heading"><div><p className="eyebrow">CLIPBOARD WORKSPACE</p><h1>Clipboard</h1><p className="subheading">A preview of the planned encrypted clipboard manager.</p></div><span className="disabled-pill">Monitoring off</span></div><div className="feature-empty"><span className="feature-icon">▧</span><h2>Clipboard monitoring is disabled</h2><p>No clipboard contents are being read or collected. History, retention, exclusions, pause/resume, and secure-note assignment will be implemented with explicit user controls.</p><button className="secondary-button" onClick={() => navigate("Settings")}>Review settings</button></div></>}

          {section === "Generator" && <><div className="page-heading"><div><p className="eyebrow">TOOLS</p><h1>Password generator</h1><p className="subheading">Generate a random sample locally in this screen.</p></div></div><section className="panel generator-panel"><label htmlFor="length">Password length <strong>{length}</strong></label><input id="length" className="range-input" type="range" min="12" max="64" value={length} onChange={(e) => setLength(Number(e.target.value))} /><div className="range-labels"><span>12 characters</span><span>64 characters</span></div><div className="generated-output"><code>{generated || "Your generated password will appear here"}</code><button className="secondary-button" onClick={copyGenerated} disabled={!generated}>{copied ? "Copied" : "Copy"}</button></div><button className="primary-button" onClick={makePassword}>✳ Generate password</button><p className="helper-text">This is a UI preview. Generated values are not saved to the vault.</p></section></>}

          {section === "Settings" && <><div className="page-heading"><div><p className="eyebrow">PREFERENCES</p><h1>Settings</h1><p className="subheading">Preview local interface preferences.</p></div></div><section className="panel settings-panel"><div className="settings-group"><h2>Appearance</h2><div className="setting-row"><span><strong>Theme</strong><small>Choose the interface appearance.</small></span><select value={appearance} onChange={(e) => setAppearance(e.target.value)}><option>Dark</option><option>Light</option><option>System</option></select></div></div><div className="settings-group"><h2>Application</h2><div className="setting-row"><span><strong>Auto-lock</strong><small>Preference preview only. No vault session exists yet.</small></span><button className={autoLock ? "toggle on" : "toggle"} onClick={() => setAutoLock(!autoLock)} aria-pressed={autoLock}><span /></button></div><div className="setting-row"><span><strong>Launch at startup</strong><small>Preference preview only. Does not change Windows startup.</small></span><button className={launchAtLogin ? "toggle on" : "toggle"} onClick={() => setLaunchAtLogin(!launchAtLogin)} aria-pressed={launchAtLogin}><span /></button></div></div><div className="settings-group"><h2>Security status</h2><div className="security-warning"><strong>Vault security is not implemented</strong><p>Authentication, encryption, encrypted persistence, backups, and recovery are still development tasks. Do not store real credentials.</p></div></div></section></>}
        </div>
      </main>

      {showAdd && <div className="modal-backdrop" role="presentation" onMouseDown={(e) => { if (e.target === e.currentTarget) setShowAdd(false); }}><section className="modal" role="dialog" aria-modal="true" aria-labelledby="add-title"><div className="modal-heading"><div><p className="eyebrow">DEMO ENTRY</p><h2 id="add-title">Add an item</h2></div><button className="icon-button" onClick={() => setShowAdd(false)} aria-label="Close">×</button></div><p className="modal-warning">Use fictional sample details only. This form does not accept or store passwords.</p><form onSubmit={addEntry}><label>Item name<input autoFocus required value={title} onChange={(e) => setTitle(e.target.value)} placeholder="e.g. Example account" /></label><label>Username / label<input value={username} onChange={(e) => setUsername(e.target.value)} placeholder="demo-user" /></label><label>Website / location<input value={website} onChange={(e) => setWebsite(e.target.value)} placeholder="example.test" /></label><label>Category<select value={category} onChange={(e) => setCategory(e.target.value)}><option>Login</option><option>Wi-Fi</option><option>Licence</option><option>Note</option></select></label><div className="modal-actions"><button type="button" className="secondary-button" onClick={() => setShowAdd(false)}>Cancel</button><button type="submit" className="primary-button">Create demo item</button></div></form></section></div>}

      {selected && <div className="modal-backdrop" role="presentation" onMouseDown={(e) => { if (e.target === e.currentTarget) setSelected(null); }}><section className="modal" role="dialog" aria-modal="true" aria-labelledby="detail-title"><div className="modal-heading"><div><p className="eyebrow">DEMO ENTRY DETAILS</p><h2 id="detail-title">{selected.title}</h2></div><button className="icon-button" onClick={() => setSelected(null)} aria-label="Close">×</button></div><div className="detail-list"><div><small>Username / label</small><strong>{selected.username}</strong></div><div><small>Website / location</small><strong>{selected.website}</strong></div><div><small>Category</small><strong>{selected.category}</strong></div><div><small>Last updated</small><strong>{selected.updated}</strong></div></div><div className="modal-actions"><button className="secondary-button" onClick={() => setSelected(null)}>Close</button><button className="danger-button" onClick={() => { setEntries((current) => current.filter((entry) => entry.id !== selected.id)); setSelected(null); }}>Delete demo item</button></div></section></div>}
    </div>
  );
}
