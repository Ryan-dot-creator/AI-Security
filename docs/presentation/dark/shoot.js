const { chromium } = require('playwright');
(async () => { const b = await chromium.launch(); const p = await b.newPage({ viewport: { width: 1920, height: 1080 } });
  for (const k of ['title','content','results','close']) { await p.goto('file://' + process.cwd() + '/bg-' + k + '.html'); await p.screenshot({ path: 'assets/bg-' + k + '.png' }); }
  await b.close(); })();
