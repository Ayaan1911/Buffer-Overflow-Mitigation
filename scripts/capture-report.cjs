const { chromium } = require('playwright');
const fs = require('node:fs/promises');
const path = require('node:path');
const http = require('node:http');
const assert = require('node:assert/strict');
(async () => {
 const root = path.resolve('demo'), out = path.resolve('report-screenshots');
 await fs.mkdir(out,{recursive:true});
 const server = http.createServer(async(req,res)=>{
  try { const name = new URL(req.url,'http://localhost').pathname.slice(1)||'index.html';
   if (!['index.html','model.js','evidence.js','app.js','styles.css'].includes(name)){res.writeHead(404);res.end();return;}
   res.setHeader('Content-Type',name.endsWith('.html')?'text/html':name.endsWith('.css')?'text/css':'text/javascript');
   res.end(await fs.readFile(path.join(root,name)));
  } catch {res.writeHead(500);res.end();}
 });
 await new Promise(r=>server.listen(3088,'127.0.0.1',r));
 const browser=await chromium.launch({headless:true});
 const page=await browser.newPage({viewport:{width:1000,height:1050},deviceScaleFactor:2});
 const errors=[];page.on('pageerror',e=>errors.push(e.message));
 const entries=[];
 async function shot(name,locator,note) {await locator.screenshot({path:path.join(out,name+'.png')}); entries.push({file:name+'.png',note});}
 async function memory(profile,input,title,name) {
  await page.goto('http://127.0.0.1:3088/#lab');
  await page.locator('#scenario').selectOption('stack');
  await page.locator('#profile').selectOption(profile);
  await page.locator('#payload').fill(input);
  await page.locator('#run').click();
  await page.waitForFunction(t=>document.getElementById('outcome-title').textContent===t,title);
  await shot(name,page.locator('.memory-panel'),profile+'; '+input.length+' input characters; '+title);
 }
 try {
  await memory('baseline','hello','Copy fits in the buffer','01-normal');
  await memory('baseline','A'.repeat(40),'Buffer boundary crossed','02-overflow');
  await memory('stack','A'.repeat(40),'Canary mismatch at function return','03-canary');
  await memory('fixed','A'.repeat(40),'Input rejected before copying','04-bounds');
  await page.goto('http://127.0.0.1:3088/#defenses');
  await page.locator('[data-stage="test"]').click();
  await page.locator('#defense-cards details').first().evaluate(el=>el.open=true);
  await shot('05-defenses',page.locator('#defenses'),'Actual defense layers page; Test filter selected');
  await page.goto('http://127.0.0.1:3088/#evidence');
  await page.locator('#results-file').setInputFiles(path.resolve('evidence/results/gcc/results.json'));
  await page.waitForFunction(()=>document.getElementById('import-status').textContent.includes('Loaded 384'));
  await page.locator('#evidence-filter').selectOption('stack');
  await page.locator('.evidence-meta').scrollIntoViewIfNeeded();
  await page.screenshot({path:path.join(out,'06-evidence-trials.png')});
  entries.push({file:'06-evidence-trials.png',note:'Imported actual GCC results; stack profile selected; upper excerpt showing provenance and trials'});
  await page.locator('#trial-rows tr').nth(5).scrollIntoViewIfNeeded();
  await page.screenshot({path:path.join(out,'06b-evidence-trial-rows.png')});
  entries.push({file:'06b-evidence-trial-rows.png',note:'Actual recorded trial rows for the stack profile after scrolling into the table'});
  const panel=page.locator('.panel').filter({has:page.getByRole('heading',{name:'Measured benign-workload cost',exact:true})});
  await shot('07-evidence-benchmarks',panel,'Measured rows for the stack profile across cases and variants');
  await page.goto('http://127.0.0.1:3088/#present');
  await shot('08-walkthrough',page.locator('#walkthrough'),'Actual teacher walkthrough panel showing all six scenes');
  assert.deepEqual(errors,[]);
  await fs.writeFile(path.join(out,'capture-manifest.json'),JSON.stringify({source_commit:process.env.GITHUB_SHA,base_demo_commit:'afcd1f3345d39711e63710edf6816597c4202484',captured_utc:new Date().toISOString(),browser:browser.version(),viewport:{width:1000,height:1050},screenshots:entries,page_errors:errors},null,2));
  console.log('Captured '+entries.length+' actual UI screenshots; no page script errors.');
 } finally {await browser.close();await new Promise(r=>server.close(r));}
})().catch(e=>{console.error(e);process.exit(1);});
