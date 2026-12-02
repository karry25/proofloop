// Live click-through of the real UI against the real local server using headless Chrome over CDP (no stubs).
import { spawn } from 'node:child_process'; import fs from 'node:fs';
const PORT = process.env.PL_PORT || 8798, OUT = process.argv[2] || '/tmp/e2eplus';
const srv = spawn('python3', ['-m', 'proofloop.server'], { env: { ...process.env, PORT, PROOFLOOP_DATA: '/tmp/e2eplus/data', PL_ACCESS_LOG: '0' }, stdio: 'ignore' });
const chrome = spawn('google-chrome', ['--headless=new', '--no-sandbox', '--disable-gpu', '--remote-debugging-port=9334', '--window-size=1200,900', '--user-data-dir=/tmp/e2eplus/prof', 'about:blank'], { stdio: 'ignore' });
const sleep = ms => new Promise(r => setTimeout(r, ms));
const log = [];
try {
  let tabs; for (let i = 0; i < 40; i++) { try { tabs = await (await fetch('http://127.0.0.1:9334/json')).json(); if (tabs.length) break } catch { } await sleep(250) }
  const ws = new WebSocket(tabs.find(t => t.type === 'page').webSocketDebuggerUrl); await new Promise(r => ws.onopen = r);
  let id = 0; const pend = {}; ws.onmessage = m => { const d = JSON.parse(m.data); if (d.id && pend[d.id]) pend[d.id](d) };
  const send = (method, params = {}) => new Promise(r => { const i = ++id; pend[i] = r; ws.send(JSON.stringify({ id: i, method, params })) });
  const ev = async e => (await send('Runtime.evaluate', { expression: e, awaitPromise: true, returnByValue: true })).result?.result?.value;
  const shot = async n => { const r = await send('Page.captureScreenshot', { format: 'png' }); fs.writeFileSync(`${OUT}/${n}.png`, Buffer.from(r.result.data, 'base64')); };
  const waitFor = async (cond, what) => { for (let i = 0; i < 80; i++) { if (await ev(cond)) { log.push('OK   ' + what); return } await sleep(250) } log.push('FAIL ' + what); await shot('fail'); log.push('TEXT '+JSON.stringify(String(await ev('document.body.innerText')).slice(0,500))); throw new Error(what) };
  await send('Page.enable'); await send('Page.navigate', { url: `http://127.0.0.1:${PORT}/` });
  await waitFor(`!!document.getElementById('b1')`, 'sign-in screen renders');
  await ev(`document.getElementById('em').value='plus@x.io';document.getElementById('pw').value='correct-horse-9';document.getElementById('b2').click()`);
  await waitFor(`document.querySelectorAll('[data-new]').length>0`, 'register + case screen');
  await ev(`document.querySelector('[data-new=insecure-shop]').click()`);
  await waitFor(`document.body.innerText.toLowerCase().includes('rule')`, 'insecure-shop case created');
  await waitFor(`[...document.querySelectorAll('#caseinfo button')].some(b=>/evals/i.test(b.textContent))`, 'header link present'); await ev(`[...document.querySelectorAll('#caseinfo button')].find(b=>/evals/i.test(b.textContent)).click()`);
  await waitFor(`!!document.getElementById('pa')`, 'Evals and guardrails screen opens'); await shot('p1_screen');
  await ev(`document.getElementById('pa').click()`);
  await waitFor(`!!document.getElementById('pl-list')`, 'analyze: checklist shown'); await shot('p2_analyze');
  const t1 = await ev(`document.body.innerText`); log.push('INFO analyze text: ' + JSON.stringify(t1.slice(0, 350)));
  log.push((/signature valid/.test(t1) ? 'OK   ' : 'FAIL ') + 'signature valid shown');
  log.push((!/sk-Zy9|live_abcdef/.test(t1) ? 'OK   ' : 'FAIL ') + 'no raw secret on screen (analyze)');
  await ev(`document.querySelector('details').open=true`); await sleep(200); await shot('p3_diff');
  await ev(`document.getElementById('pf').click()`);
  await waitFor(`/Fix loop/.test(document.body.innerText)`, 'fix mode: loop shown', ); await shot('p4_fix');
  const t2 = await ev(`document.body.innerText`); log.push('INFO fix text: ' + JSON.stringify(t2.slice(0, 500)));
  log.push((!/sk-Zy9|live_abcdef/.test(t2) ? 'OK   ' : 'FAIL ') + 'no raw secret on screen (fix)');
  log.push((/FIXED/.test(t2) ? 'OK   ' : 'FAIL ') + 'FIXED items listed');
  log.push((/not clean|clean/i.test(t2) ? 'OK   ' : 'FAIL ') + 'verdict stamp shown');
  await ev(`window.scrollTo(0,0)`);
  ws.close();
} catch (e) { log.push('ERROR ' + e.message); try{ await shot('err'); log.push('TEXT '+JSON.stringify((await ev('document.body.innerText')).slice(0,400)))}catch(_){} }
finally { fs.writeFileSync(`${OUT}/e2e_log.txt`, log.join('\n')); console.log(log.join('\n')); chrome.kill('SIGKILL'); srv.kill('SIGKILL'); setTimeout(() => process.exit(0), 200) }
