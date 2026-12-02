import React, { useEffect, useState, useCallback } from "react";
import { createRoot } from "react-dom/client";

let CSRF = "1";
async function api(path, method = "GET", body) {
  const r = await fetch(path, { method, headers: { "Content-Type": "application/json", "X-PL-CSRF": CSRF }, body: body ? JSON.stringify(body) : undefined });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || "Error " + r.status);
  if (j && j.csrf) CSRF = j.csrf;
  return j;
}

async function uploadZip(file) {
  const r = await fetch("/api/upload/zip?name=" + encodeURIComponent(file.name.replace(/\.zip$/i, "")), { method: "POST", headers: { "Content-Type": "application/zip", "X-PL-CSRF": CSRF }, body: file });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || "Error " + r.status);
  return j;
}

const FIXTURES = [
  { id: "insecure-shop", name: "Insecure shop", note: "Hard-coded key, leaky login codes, weak hashing." },
  { id: "tenant-bug", name: "Leaky tenants", note: "A customer can read another customer's invoices." },
  { id: "approval-bug", name: "Fake approvals", note: "A job says approved even when the action failed." },
];

const Icon = ({ d, size = 18 }) => (
  <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d={d} /></svg>
);
const I = {
  shield: "M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6l8-3z",
  folder: "M3 7a2 2 0 012-2h4l2 2h8a2 2 0 012 2v8a2 2 0 01-2 2H5a2 2 0 01-2-2V7z",
  play: "M8 5v14l11-7z",
  check: "M5 12l5 5 9-10",
  alert: "M12 8v5m0 3h.01M10.3 3.9L2.4 18a2 2 0 001.7 3h15.8a2 2 0 001.7-3L13.7 3.9a2 2 0 00-3.4 0z",
  out: "M15 12H3m0 0l4-4m-4 4l4 4M10 5h8a2 2 0 012 2v10a2 2 0 01-2 2h-8",
};

function Badge({ tone, children }) { return <span className={"badge b-" + tone}>{children}</span>; }

function Login({ onDone }) {
  const [email, setEmail] = useState(""); const [pw, setPw] = useState(""); const [code, setCode] = useState("");
  const [mode, setMode] = useState("login"); const [err, setErr] = useState(""); const [busy, setBusy] = useState(false);
  const submit = async (e) => {
    e.preventDefault(); setBusy(true); setErr("");
    try { await api("/api/" + (mode === "login" ? "login" : "register"), "POST", { email, password: pw, code: code || undefined }); onDone(); }
    catch (x) { setErr(x.message); } finally { setBusy(false); }
  };
  return (
    <main className="center">
      <form className="card auth" onSubmit={submit}>
        <div className="logo"><Icon d={I.shield} size={22} /> ProofLoop</div>
        <h1>{mode === "login" ? "Sign in" : "Create your account"}</h1>
        <p className="muted">Check code, see what is really proven, and what is not.</p>
        <label htmlFor="em">Email</label>
        <input id="em" type="email" autoComplete="username" value={email} onChange={(e) => setEmail(e.target.value)} required />
        <label htmlFor="pw">Password (10 or more characters)</label>
        <input id="pw" type="password" autoComplete={mode === "login" ? "current-password" : "new-password"} minLength={10} value={pw} onChange={(e) => setPw(e.target.value)} required />
        {mode === "login" && (<><label htmlFor="mc">Authenticator code (only if you turned on two-step sign-in)</label>
          <input id="mc" inputMode="numeric" maxLength={6} autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} /></>)}
        {err && <div className="err" role="alert">{err}</div>}
        <button className="btn primary" disabled={busy}>{busy ? "Working..." : mode === "login" ? "Sign in" : "Create account"}</button>
        <button type="button" className="link" onClick={() => setMode(mode === "login" ? "register" : "login")}>{mode === "login" ? "Create a new account instead" : "I already have an account"}</button>
      </form>
    </main>
  );
}

function Drop({ onFresh, busy }) {
  const [over, setOver] = useState(false); const [tab, setTab] = useState("zip"); const [code, setCode] = useState(""); const [fname, setFname] = useState("");
  const [err, setErr] = useState(""); const [work, setWork] = useState(false);
  const go = async (fn) => { setWork(true); setErr(""); try { onFresh(await fn()); } catch (x) { setErr(x.message); } finally { setWork(false); } };
  const takeFile = (f) => { if (!f) return; if (!/\.zip$/i.test(f.name)) { setErr("Please drop a .zip file, or paste code in the other tab."); return; } go(() => uploadZip(f)); };
  return (
    <div className="card drop">
      <div className="tabs" role="tablist">
        <button role="tab" aria-selected={tab === "zip"} className={tab === "zip" ? "tab on" : "tab"} onClick={() => setTab("zip")}>Drop a zip file</button>
        <button role="tab" aria-selected={tab === "code"} className={tab === "code" ? "tab on" : "tab"} onClick={() => setTab("code")}>Paste code instead</button>
      </div>
      {tab === "zip" ? (
        <label className={"zone" + (over ? " over" : "")} onDragOver={(e) => { e.preventDefault(); setOver(true); }} onDragLeave={() => setOver(false)}
          onDrop={(e) => { e.preventDefault(); setOver(false); takeFile(e.dataTransfer.files[0]); }}>
          <Icon d="M12 16V4m0 0l-4 4m4-4l4 4M4 16v3a1 1 0 001 1h14a1 1 0 001-1v-3" size={28} />
          <b>{work ? "Unpacking safely and checking..." : "Drop your project .zip here"}</b>
          <span className="muted">or click to choose a file. Up to 20 MB. Checked on this computer only.</span>
          <input type="file" accept=".zip,application/zip" hidden disabled={work || busy} onChange={(e) => takeFile(e.target.files[0])} />
        </label>
      ) : (
        <div className="paste">
          <textarea aria-label="Code to check" placeholder="Paste your code here" value={code} onChange={(e) => setCode(e.target.value)} rows={14} spellCheck={false} />
          <div className="row2"><input aria-label="File name (optional)" placeholder="File name, optional (for example app.py)" value={fname} onChange={(e) => setFname(e.target.value)} />
            <button className="btn primary" disabled={work || busy || !code.trim()} onClick={() => go(() => api("/api/upload/code", "POST", { code, filename: fname || undefined, name: fname || "Pasted code" }))}>{work ? "Checking..." : "Check this code"}</button></div>
        </div>
      )}
      {err && <div className="err" role="alert">{err}</div>}
      <p className="note">The files are unpacked into a fresh folder with size, path and link checks, then checked inside the sandbox on a copy. Your original is never edited and nothing is sent or pushed.</p>
    </div>
  );
}

function Projects({ projects, onOpen, onCreate, onFresh, busy, err }) {
  return (
    <section>
      <h1>Check your code</h1>
      <p className="lead">Add your code, ProofLoop checks it safely on a copy, then you read a short report.</p>
      <ol className="steps">
        <li><b>1</b><span>Add your code<small>Drop a zip or paste it</small></span></li>
        <li><b>2</b><span>We check it<small>In a locked-down sandbox, about 10 to 90 seconds</small></span></li>
        <li><b>3</b><span>Read the report<small>Plain words, nothing is changed</small></span></li>
      </ol>
      <Drop onFresh={onFresh} busy={busy} />
      {err && <div className="err" role="alert">{err}</div>}
      <h2>Your earlier checks</h2>
      {projects.length === 0 && <p className="note">Nothing yet. Your checks will show up here.</p>}
      {projects.length > 0 && (<div className="grid">{projects.map((p) => (
        <button key={p.id} className="card tile" onClick={() => onOpen(p)}><Icon d={I.folder} /><b>{p.name}</b><span className="muted">{p.id}</span></button>))}</div>)}
      <details className="more"><summary>No code handy? Try a sample</summary>
      <div className="grid">{FIXTURES.map((f) => (
        <div key={f.id} className="card tile static"><b>{f.name}</b><span className="muted">{f.note}</span>
          <button className="btn" disabled={busy} onClick={() => onCreate(f)}>Use this sample</button></div>))}</div></details>
    </section>
  );
}

function Stat({ label, value, tone }) { return <div className={"stat " + (tone || "")}><span>{label}</span><strong>{value}</strong></div>; }

function Report({ r }) {
  const nm = r.names || {};
  const rep = r.report, clean = rep.loop.verdict === "CLEAN", m = rep.evals.mutation || {};
  const mut = m.mutants ? `${m.killed} of ${m.mutants} deliberate breaks caught (${Math.round(m.kill_rate * 100)}%)` : (m.status || "none run here (Python tests only; JS/Go results are in the card below)");
  const rg = (rep.reference_gates || {}).findings || [];
  return (
    <div className="stack">
      <div className="card verdict">
        <div className={"stamp " + (clean ? "ok" : "bad")}><Icon d={clean ? I.check : I.alert} size={22} />{clean ? "Clean" : (!rep.bug_count && !rg.length ? "No issues found by the checks that ran" : "Not clean")}</div>
        <p className="muted">{r.mode === "fix" ? "Checked after trying fixes on a copy." : "Checked. Nothing was changed."} Commit <code>{String(r.sha || "").slice(0, 10)}</code>. Report signature {r.verify && r.verify.valid ? "valid" : <b>INVALID</b>}.</p>
        <div className="stats">
          <Stat label="Bugs found" value={rep.bug_count} tone={rep.bug_count ? "warn" : ""} />
          <Stat label="Security flags" value={((rep.reference_gates || {}).findings || []).length} tone={((rep.reference_gates || {}).findings || []).length ? "warn" : ""} />
          <Stat label="Baseline checks" value={rep.evals.baseline.status} tone={rep.evals.baseline.status === "PASS" ? "good" : "warn"} />
          <Stat label="Deliberate breaks caught" value={m.mutants ? `${m.killed}/${m.mutants}` : "n/a"} />
        </div>
        <p className="note">Mutation check: {mut}. These numbers come from ProofLoop's own sets and are not an independent benchmark.</p>
      </div>
      {r.checklist.length > 0 && (<div className="card"><h2>Checklist</h2><ul className="rows">{r.checklist.map((c, i) => (
        <li key={i}><Badge tone="warn">open</Badge><code>{c.file}:{c.line}</code><span>{nm[c.rule] || c.rule} <span className="muted">({c.rule})</span></span></li>))}</ul></div>)}
      {r.loop.length > 0 && (<div className="card"><h2>Fix loop</h2><ul className="rows">{r.loop.map((i, k) => (
        <li key={k}><Badge tone={i.status === "FIXED" ? "good" : "bad"}>{i.status}</Badge><span>{nm[i.rule] || nm[i.id] || i.id}</span><span className="muted">rounds {i.rounds}, reverts {i.reverts}</span></li>))}</ul></div>)}
      {rg.length > 0 && (<div className="card"><h2>Reference gates</h2><ul className="rows">{rg.slice(0, 20).map((f, i) => (<li key={i}><Badge tone="warn">{f.rule || f.id}</Badge><code>{f.file}:{f.line}</code><span className="muted">{nm[f.rule || f.id] || f.title}</span></li>))}</ul></div>)}
      {r.no_safe_fix && r.no_safe_fix.length > 0 && <p className="note">No safe automatic fix (needs a person): {r.no_safe_fix.join(", ")}</p>}
      {r.preview_diff && (<details className="card"><summary>See the proposed changes (secrets masked)</summary><pre>{r.preview_diff}</pre></details>)}
      <details className="card"><summary>What was not checked</summary><ul>{rep.not_checked.map((n, i) => <li key={i}>{n}</li>)}</ul></details>
      <p className="note">Your original code is never edited. Changes exist only in a temporary copy. Nothing is pushed or uploaded.</p>
    </div>
  );
}

function Languages({ langs }) {
  const rows = Object.entries(langs || {});
  if (!rows.length) return null;
  return (<div className="card"><h2>Languages found</h2><ul className="rows">{rows.map(([l, i]) => (
    <li key={l}><Badge tone={i.support === "built" ? "good" : i.support === "partly" ? "warn" : "bad"}>{i.support}</Badge><b>{l}</b><span className="muted">{i.files} files, {i.lines} lines</span><span className="note full">{i.note}</span></li>))}</ul></div>);
}

function LangChecks({ checks }) {
  const rows = Object.entries(checks || {});
  if (!rows.length) return null;
  return (<div className="card"><h2>Tests in other languages</h2>
    <p className="note">The project's own tests ran in the sandbox, then a few lines were broken on purpose to see if the tests notice. Small sample, ProofLoop's own method, not an independent score.</p>
    <ul className="rows">{rows.map(([l, v]) => (
      <li key={l}><Badge tone={v.status === "OK" ? (v.killed === v.mutants_run ? "good" : "warn") : "bad"}>{v.status === "OK" ? "ran" : "blocked"}</Badge><b>{l}</b>
        {v.status === "OK" ? <span>{v.killed} of {v.mutants_run} deliberate breaks caught. Own tests passed on the original: {v.baseline && v.baseline.passed != null ? v.baseline.passed : "yes"}.</span> : <span className="muted">{v.why || v.status}</span>}
        {(v.baseline && v.baseline.notes || []).map((n, i) => <span key={i} className="note full">{n}</span>)}</li>))}</ul></div>);
}

function Progress({ mode }) {
  const [t, setT] = useState(0);
  useEffect(() => { const i = setInterval(() => setT((x) => x + 1), 1000); return () => clearInterval(i); }, []);
  const steps = ["Copy your code into a safe sandbox", "Run the project's own tests", "Break lines on purpose to see if tests notice", "Scan for risky patterns (secrets, unsafe calls)", mode === "fix" ? "Try fixes on the copy and re-check" : "Write the report"];
  return (<div className="card progress" role="status" aria-live="polite">
    <h2>Checking... {t}s</h2><div className="bar"><i /></div>
    <p className="note">Usually 10 to 90 seconds, longer for big projects. Please keep this page open. This is what happens, in order:</p>
    <ol>{steps.map((x, i) => <li key={i}>{x}</li>)}</ol></div>);
}

function Summary({ r }) {
  const rep = r.report, rg = (rep.reference_gates || {}).findings || [];
  const n = rep.bug_count || 0, g = rg.length;
  const lc = Object.entries(r.language_checks || {});
  let head, tone;
  if (n + g === 0) { head = "No problems found by the checks that ran."; tone = "good"; }
  else { head = `${n + g} thing${n + g === 1 ? "" : "s"} to look at (${n} bug${n === 1 ? "" : "s"}, ${g} security flag${g === 1 ? "" : "s"}).`; tone = "warn"; }
  const m = rep.evals.mutation || {};
  return (<div className={"card summary " + tone}><h2>{head}</h2>
    <ul>
      {n + g === 0 && <li>"No problems" is not a guarantee. See "What was not checked" below.</li>}
      {n + g > 0 && <li>Start with the Checklist below. Each line names the file and line number.</li>}
      {m.mutants ? <li>Your tests noticed {m.killed} of {m.mutants} deliberate breaks. Fewer is weaker tests.</li> : null}
      {lc.map(([l, v]) => v.status === "OK" ? <li key={l}>{l}: your tests noticed {v.killed} of {v.mutants_run} deliberate breaks.</li> : <li key={l}>{l}: could not run the tests here.</li>)}
      <li>Your original files were not changed. Nothing was sent anywhere.</li>
    </ul></div>);
}

function Case({ project, autorun }) {
  const [res, setRes] = useState(null); const [busy, setBusy] = useState(""); const [err, setErr] = useState("");
  useEffect(() => { setRes(null); if (autorun) { run("analyze"); } else api(`/api/projects/${project.id}/plus`).then(setRes).catch(() => {}); /* eslint-disable-next-line */ }, [project.id]);
  const run = async (mode) => {
    setBusy(mode); setErr("");
    try { setRes(await api(`/api/projects/${project.id}/plus`, "POST", { mode })); } catch (x) { setErr(x.message); } finally { setBusy(""); }
  };
  return (
    <section>
      <h1>{project.name}</h1>
      <p className="muted">Finds bugs and risky code, checks whether your tests would catch mistakes, and can try fixes on a copy.</p>
      <div className="actions">
        <button className="btn primary" disabled={!!busy} onClick={() => run("analyze")}><Icon d={I.play} size={16} />{busy === "analyze" ? "Checking..." : res ? "Check again" : "Run the check"}</button>
        <button className="btn" disabled={!!busy} onClick={() => run("fix")}>{busy === "fix" ? "Trying fixes..." : "Try safe fixes (on a copy only)"}</button>
      </div>
      {err && <div className="err" role="alert">{err}</div>}
      {busy ? <Progress mode={busy} /> : null}
      {!busy && res && res.report ? <><Summary r={res} /><Report r={res} /><LangChecks checks={res.language_checks} /><Languages langs={res.languages} /></> : (!busy && <p className="note">No result yet. Press the blue button.</p>)}
    </section>
  );
}

function App() {
  const [user, setUser] = useState(null); const [ready, setReady] = useState(false);
  const [projects, setProjects] = useState([]); const [current, setCurrent] = useState(null);
  const [busy, setBusy] = useState(false); const [err, setErr] = useState(""); const [fresh, setFresh] = useState(false);
  const load = useCallback(async () => { setProjects(await api("/api/projects")); setUser(true); }, []);
  useEffect(() => { load().catch(() => setUser(false)).finally(() => setReady(true)); }, [load]);
  if (!ready) return <main className="center"><p className="muted">Loading...</p></main>;
  if (!user) return <Login onDone={() => load().catch((x) => setErr(x.message))} />;
  const create = async (f) => {
    setBusy(true); setErr("");
    try { const p = await api("/api/projects", "POST", { fixture: f.id, name: f.name }); await load(); setCurrent(p); } catch (x) { setErr(x.message); } finally { setBusy(false); }
  };
  const onFresh = async (p) => { await load(); setFresh(true); setCurrent(p); };
  const logout = async () => { await api("/api/logout", "POST").catch(() => {}); setUser(false); setCurrent(null); };
  return (
    <div className="shell">
      <aside className="side">
        <div className="logo"><Icon d={I.shield} size={22} /> ProofLoop</div>
        <nav>
          <button className={!current ? "nav on" : "nav"} onClick={() => { setCurrent(null); setFresh(false); }}><Icon d={I.folder} />Home</button>
          {current && <button className="nav on"><Icon d={I.play} />{current.name}</button>}
        </nav>
        <button className="nav foot" onClick={logout}><Icon d={I.out} />Sign out</button>
      </aside>
      <main className="content">
        {current ? <Case key={current.id} project={current} autorun={fresh} /> : <Projects projects={projects} onOpen={(p) => { setFresh(false); setCurrent(p); }} onCreate={create} onFresh={onFresh} busy={busy} err={err} />}
      </main>
    </div>
  );
}

createRoot(document.getElementById("root")).render(<App />);
