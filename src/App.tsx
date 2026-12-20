import { useEffect, useState, type FormEvent, type CSSProperties } from "react";
import { invoke } from "@tauri-apps/api/core";

type VaultRecordSummary = {
  id: string;
  title: string;
  username: string;
  website: string;
  category: string;
};
type VaultRecord = VaultRecordSummary & { password: string };

const page: CSSProperties = {
  minHeight: "100vh", display: "grid", placeItems: "center",
  background: "#0b1020", color: "#e8ecf7", padding: 24,
  fontFamily: "Inter, system-ui, sans-serif",
};
const panel: React.CSSProperties = {
  width: "min(100%, 760px)", background: "#141c30", border: "1px solid #293653",
  borderRadius: 18, padding: 28, boxSizing: "border-box",
  boxShadow: "0 24px 80px #0006",
};
const field: React.CSSProperties = {
  width: "100%", boxSizing: "border-box", padding: "12px 14px", marginTop: 7,
  borderRadius: 9, border: "1px solid #354563", background: "#0d1527",
  color: "#f4f6ff", fontSize: 15,
};
const button: React.CSSProperties = {
  padding: "11px 16px", border: 0, borderRadius: 9, cursor: "pointer",
  background: "#8172f5", color: "white", fontWeight: 700, fontSize: 14,
};
const secondary: React.CSSProperties = {
  ...button, background: "#263550", border: "1px solid #3a4b6b",
};
const label: React.CSSProperties = { display: "block", marginTop: 15, color: "#bdc8df", fontSize: 13, fontWeight: 600 };
const muted: React.CSSProperties = { color: "#9eabc5", lineHeight: 1.6, fontSize: 14 };

export default function App() {
  const [vaultExists, setVaultExists] = useState<boolean | null>(null);
  const [unlocked, setUnlocked] = useState(false);
  const [masterPassword, setMasterPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [records, setRecords] = useState<VaultRecordSummary[]>([]);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [showAdd, setShowAdd] = useState(false);
  const [selected, setSelected] = useState<VaultRecord | null>(null);
  const [reveal, setReveal] = useState(false);
  const [title, setTitle] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [website, setWebsite] = useState("");
  const [category, setCategory] = useState("Login");

  useEffect(() => {
    invoke<boolean>("vault_exists")
      .then(setVaultExists)
      .catch((reason: unknown) => setError(String(reason)));
  }, []);

  async function refreshRecords() {
    const result = await invoke<VaultRecordSummary[]>("get_records");
    setRecords(result);
  }

  async function authenticate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    if (!vaultExists && masterPassword !== confirmPassword) {
      setError("The master passwords do not match.");
      return;
    }
    setBusy(true);
    try {
      if (vaultExists) {
        await invoke("unlock_vault", { masterPassword });
      } else {
        await invoke("create_vault", { masterPassword });
        setVaultExists(true);
      }
      setMasterPassword("");
      setConfirmPassword("");
      await refreshRecords();
      setUnlocked(true);
    } catch (reason) {
      setError(String(reason));
    } finally {
      setBusy(false);
    }
  }

  async function openRecord(recordId: string) {
    setError("");
    try {
      const record = await invoke<VaultRecord>("get_record", { recordId });
      setSelected(record);
      setReveal(false);
    } catch (reason) {
      setError(String(reason));
    }
  }

  async function lock() {
    try {
      await invoke("lock_vault");
      setUnlocked(false);
      setRecords([]);
      setSelected(null);
      setReveal(false);
    } catch (reason) {
      setError(String(reason));
    }
  }

  async function saveRecord(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    setBusy(true);
    try {
      await invoke("add_record", { title, username, password, website, category });
      setTitle(""); setUsername(""); setPassword(""); setWebsite("");
      setCategory("Login"); setShowAdd(false);
      await refreshRecords();
    } catch (reason) {
      setError(String(reason));
    } finally {
      setBusy(false);
    }
  }

  async function removeRecord(id: string) {
    if (!window.confirm("Permanently delete this vault item?")) return;
    try {
      await invoke("delete_record", { recordId: id });
      setSelected(null);
      setReveal(false);
      await refreshRecords();
    } catch (reason) {
      setError(String(reason));
    }
  }

  if (vaultExists === null) {
    return <main style={page}><section style={panel}><h1>MasterKey</h1><p style={muted}>Connecting to the local vault engine…</p>{error && <p role="alert">{error}</p>}</section></main>;
  }

  if (!unlocked) {
    return (
      <main style={page}>
        <section style={{ ...panel, maxWidth: 440 }}>
          <div style={{ fontSize: 13, color: "#a99fff", letterSpacing: 2, fontWeight: 800 }}>MASTERKEY · LOCAL VAULT</div>
          <h1 style={{ fontSize: 32, marginBottom: 8 }}>{vaultExists ? "Unlock your vault" : "Create your vault"}</h1>
          <p style={muted}>{vaultExists ? "Your encrypted vault is stored locally on this device." : "Create a master password to generate and protect your local vault encryption key."}</p>
          <form onSubmit={authenticate}>
            <label style={label}>Master password<input style={field} type="password" autoComplete="current-password" minLength={12} required value={masterPassword} onChange={(event) => setMasterPassword(event.target.value)} /></label>
            {!vaultExists && <label style={label}>Confirm master password<input style={field} type="password" autoComplete="new-password" minLength={12} required value={confirmPassword} onChange={(event) => setConfirmPassword(event.target.value)} /></label>}
            {error && <p role="alert" style={{ color: "#ff9caa", fontSize: 13 }}>{error}</p>}
            <button style={{ ...button, width: "100%", marginTop: 22 }} disabled={busy}>{busy ? "Please wait…" : vaultExists ? "Unlock vault" : "Create encrypted vault"}</button>
          </form>
          {!vaultExists && <p style={{ ...muted, fontSize: 12, marginTop: 18 }}>Keep your master password safe. There is no password reset that can decrypt a vault if the password is lost. Recovery options are not implemented yet.</p>}
        </section>
      </main>
    );
  }

  return (
    <main style={{ ...page, display: "block", padding: "32px max(20px, calc((100vw - 900px) / 2))" }}>
      <header style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 16, marginBottom: 28 }}>
        <div><div style={{ color: "#a99fff", fontSize: 12, fontWeight: 800, letterSpacing: 2 }}>MASTERKEY</div><h1 style={{ margin: "5px 0" }}>Your vault</h1><p style={{ ...muted, margin: 0 }}>Encrypted local storage · {records.length} item{records.length === 1 ? "" : "s"}</p></div>
        <button style={secondary} onClick={lock}>Lock vault</button>
      </header>
      <section style={panel}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12, flexWrap: "wrap" }}>
          <div><h2 style={{ margin: 0 }}>Vault items</h2><p style={muted}>Secrets are encrypted before they are written to SQLite.</p></div>
          <button style={button} onClick={() => setShowAdd(true)}>＋ New item</button>
        </div>
        {error && <p role="alert" style={{ color: "#ff9caa" }}>{error}</p>}
        {records.length === 0 ? <p style={muted}>Your vault is empty. Add your first item.</p> : records.map((record) => (
          <button key={record.id} onClick={() => void openRecord(record.id)} style={{ display: "flex", width: "100%", textAlign: "left", justifyContent: "space-between", gap: 12, alignItems: "center", padding: 15, marginTop: 10, borderRadius: 10, border: "1px solid #293653", background: "#0d1527", color: "inherit", cursor: "pointer" }}>
            <span><strong>{record.title}</strong><span style={{ display: "block", color: "#9eabc5", fontSize: 13, marginTop: 4 }}>{record.username || "No username"} · {record.website || "No website"}</span></span>
            <span style={{ color: "#a99fff", fontSize: 12 }}>{record.category}</span>
          </button>
        ))}
      </section>
      <p style={{ ...muted, fontSize: 12, marginTop: 18 }}>Development build: record contents are authenticated-encrypted, but the SQLite database itself and some filesystem metadata are not encrypted. This is not yet independently security-audited.</p>

      {showAdd && <div style={{ position: "fixed", inset: 0, background: "#000a", display: "grid", placeItems: "center", padding: 20 }}>
        <form onSubmit={saveRecord} style={{ ...panel, maxWidth: 520, maxHeight: "90vh", overflow: "auto" }}>
          <h2 style={{ marginTop: 0 }}>New vault item</h2>
          <label style={label}>Title<input style={field} required value={title} onChange={(event) => setTitle(event.target.value)} /></label>
          <label style={label}>Username<input style={field} value={username} onChange={(event) => setUsername(event.target.value)} /></label>
          <label style={label}>Password<input style={field} type="password" value={password} onChange={(event) => setPassword(event.target.value)} /></label>
          <label style={label}>Website<input style={field} value={website} onChange={(event) => setWebsite(event.target.value)} /></label>
          <label style={label}>Category<select style={field} value={category} onChange={(event) => setCategory(event.target.value)}><option>Login</option><option>Wi-Fi</option><option>Licence</option><option>Note</option></select></label>
          <div style={{ display: "flex", justifyContent: "flex-end", gap: 10, marginTop: 22 }}><button type="button" style={secondary} onClick={() => { setShowAdd(false); setTitle(""); setUsername(""); setPassword(""); setWebsite(""); setCategory("Login"); }}>Cancel</button><button style={button} disabled={busy}>{busy ? "Encrypting…" : "Save encrypted item"}</button></div>
        </form>
      </div>}

      {selected && <div style={{ position: "fixed", inset: 0, background: "#000a", display: "grid", placeItems: "center", padding: 20 }}>
        <section style={{ ...panel, maxWidth: 520 }}>
          <h2 style={{ marginTop: 0 }}>{selected.title}</h2>
          <p style={muted}>{selected.category} · {selected.website}</p>
          <div style={{ marginTop: 18 }}><small style={muted}>Username</small><div>{selected.username || "Not set"}</div></div>
          <div style={{ marginTop: 18 }}><small style={muted}>Password</small><div style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}><code>{reveal ? selected.password : "••••••••••••"}</code><button style={secondary} onClick={() => setReveal(!reveal)}>{reveal ? "Hide" : "Reveal"}</button></div></div>
          <div style={{ display: "flex", justifyContent: "space-between", gap: 10, marginTop: 28 }}><button style={secondary} onClick={() => setSelected(null)}>Close</button><button style={{ ...button, background: "#a33c54" }} onClick={() => removeRecord(selected.id)}>Delete item</button></div>
        </section>
      </div>}
    </main>
  );
}
