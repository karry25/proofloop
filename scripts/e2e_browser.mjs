// Live click-through of the real UI against the real local server using headless Chrome over CDP (no stubs).
import { spawn } from 'node:child_process'; import fs from 'node:fs';
const PORT = process.env.PL_PORT || 8799, OUT = process.argv[2] || '/tmp/e2e';
const srv = spawn('python3', ['-m', 'proofloop.server'], { env: { ...process.env, PORT, PROOFLOOP_DATA: '/tmp/e2e/data', PL_ACCESS_LOG: '0' }, stdio: 'ignore' });
const chrome = spawn('google-chrome', ['--headless=new', '--no-sandbox', '--disable-gpu', '--remote-debugging-port=9333', '--window-size=1200,900', '--user-data-dir=/tmp/e2e/prof', 'about:blank'], { stdio: 'ignore' });
const sleep = ms => new Promise(r => setTimeout(r, ms));
const log = [];
try {
  let tabs; for (let i = 0; i < 40; i++) { try { tabs = await (await fetch('http://127.0.0.1:9333/json')).json(); if (tabs.length) break } catch { } await sleep(250) }
  const ws = new WebSocket(tabs.find(t => t.type === 'page').webSocketDebuggerUrl); await new Promise(r => ws.onopen = r);
  let id = 0; const pend = {}; ws.onmessage = m => { const d = JSON.parse(m.data); if (d.id && pend[d.id]) pend[d.id](d) };
  const send = (method, params = {}) => new Promise(r => { const i = ++id; pend[i] = r; ws.send(JSON.stringify({ id: i, method, params })) });
  const ev = async e => (await send('Runtime.evaluate', { expression: e, awaitPromise: true, returnByValue: true })).result?.result?.value;
  const shot = async n => { const r = await send('Page.captureScreenshot', { format: 'png' }); fs.writeFileSync(`${OUT}/${n}.png`, Buffer.from(r.result.data, 'base64')); };
  const waitFor = async (cond, what) => { for (let i = 0; i < 80; i++) { if (await ev(cond)) { log.push('OK   ' + what); return } await sleep(250) } log.push('FAIL ' + what); throw new Error(what) };
  await send('Page.enable'); await send('Page.navigate', { url: `http://127.0.0.1:${PORT}/` });
  await waitFor(`!!document.getElementById('b1')`, 'sign-in screen renders'); await shot('e1_signin');
  await ev(`document.getElementById('em').value='e2e@x.io';document.getElementById('pw').value='correct-horse-9';document.getElementById('b2').click()`);
  await waitFor(`document.body.innerText.includes('Case') || document.querySelectorAll('[data-new]').length>0`, 'register + land on case screen (CSRF token flow)'); await shot('e2_case');
  await ev(`document.querySelector('[data-new=tenant-bug]').click()`);
  await waitFor(`document.body.innerText.toLowerCase().includes('rule')`, 'new fixture project -> rules screen'); await shot('e3_rules');
  const txt = await ev(`document.body.innerText`); log.push('INFO rules screen text starts: ' + JSON.stringify(txt.slice(0, 120)));
  await ev(`(document.getElementById('go')||{click(){}}).click()`); await sleep(500);
  await waitFor(`!!document.getElementById('go') || document.body.innerText.includes('HUMAN')`, 'rules step progressed'); await shot('e4_next');
  const t2 = await ev(`document.body.innerText`); log.push('INFO after click: ' + JSON.stringify(t2.slice(0, 200)));
  await ev(`document.getElementById('go').click()`);
  await waitFor(`/blocked|ready for review/i.test(document.body.innerText)`, 'audit ran, verdict stamp shown'); await shot('e5_verdict');
  const v = await ev(`document.body.innerText`); log.push('INFO verdict: ' + JSON.stringify(v.slice(0, 400)));
  await ev(`document.querySelector('.ledger .row')&&document.querySelector('.ledger .row').click()`); await sleep(300); await shot('e6_ledger_open');
  log.push('INFO ledger detail has new coverage text: ' + await ev(`/what was actually checked/i.test(document.body.innerText)`));
  await ev(`document.getElementById('go').click()`);
  await waitFor(`/branch/i.test(document.body.innerText)`, 'repair + re-verify shown on proof screen'); await shot('e7_proof');
  log.push('INFO proof: ' + JSON.stringify((await ev(`document.body.innerText`)).slice(0, 400)));
  ws.close();
} catch (e) { log.push('ERROR ' + e.message) }
finally { fs.writeFileSync(`${OUT}/e2e_log.txt`, log.join('\n')); console.log(log.join('\n')); chrome.kill('SIGKILL'); srv.kill('SIGKILL'); setTimeout(() => process.exit(0), 200) }
