const fs = require('fs');
const base = `*{margin:0}body{width:1920px;height:1080px;overflow:hidden;background:#0B1220}`;
const grid = (op, size) => `background-image:linear-gradient(rgba(255,255,255,${op}) 1px,transparent 1px),linear-gradient(90deg,rgba(255,255,255,${op}) 1px,transparent 1px);background-size:${size}px ${size}px;`;
const dots = (op, size) => `background-image:radial-gradient(rgba(255,255,255,${op}) 1px,transparent 1.2px);background-size:${size}px ${size}px;`;
const pages = {
  title: `<div style="position:absolute;inset:0;${grid(0.035, 64)}-webkit-mask-image:radial-gradient(ellipse 70% 80% at 70% 45%,#000 30%,transparent 80%)"></div>
    <div style="position:absolute;width:1400px;height:1400px;right:-420px;top:-520px;background:radial-gradient(circle,rgba(76,141,255,.42),rgba(76,141,255,0) 62%)"></div>
    <div style="position:absolute;width:1100px;height:1100px;left:-460px;bottom:-640px;background:radial-gradient(circle,rgba(95,212,232,.20),rgba(95,212,232,0) 60%)"></div>
    <div style="position:absolute;width:760px;height:760px;right:120px;top:160px;border-radius:50%;border:1px solid rgba(124,170,255,.12)"></div>
    <div style="position:absolute;width:1040px;height:1040px;right:-20px;top:20px;border-radius:50%;border:1px solid rgba(124,170,255,.07)"></div>
    <div style="position:absolute;inset:0;background:radial-gradient(ellipse at center,transparent 55%,rgba(5,9,18,.55))"></div>`,
  content: `<div style="position:absolute;inset:0;${dots(0.06, 32)}-webkit-mask-image:linear-gradient(180deg,#000,transparent 70%)"></div>
    <div style="position:absolute;width:1300px;height:1300px;right:-560px;top:-760px;background:radial-gradient(circle,rgba(76,141,255,.22),rgba(76,141,255,0) 60%)"></div>
    <div style="position:absolute;inset:0;background:radial-gradient(ellipse at 40% 40%,transparent 60%,rgba(5,9,18,.45))"></div>`,
  results: `<div style="position:absolute;inset:0;${dots(0.06, 32)}-webkit-mask-image:linear-gradient(180deg,#000,transparent 70%)"></div>
    <div style="position:absolute;width:900px;height:620px;left:-60px;top:110px;background:radial-gradient(ellipse,rgba(255,107,90,.26),rgba(255,107,90,0) 62%)"></div>
    <div style="position:absolute;width:900px;height:620px;left:820px;top:110px;background:radial-gradient(ellipse,rgba(95,212,232,.24),rgba(95,212,232,0) 62%)"></div>
    <div style="position:absolute;inset:0;background:radial-gradient(ellipse at 40% 40%,transparent 60%,rgba(5,9,18,.45))"></div>`,
  close: `<div style="position:absolute;inset:0;${grid(0.03, 64)}-webkit-mask-image:radial-gradient(ellipse 80% 70% at 50% 100%,#000 20%,transparent 75%)"></div>
    <div style="position:absolute;width:1600px;height:1000px;left:160px;bottom:-640px;background:radial-gradient(ellipse,rgba(76,141,255,.38),rgba(76,141,255,0) 62%)"></div>
    <div style="position:absolute;width:900px;height:900px;right:-380px;top:-480px;background:radial-gradient(circle,rgba(95,212,232,.16),rgba(95,212,232,0) 60%)"></div>`,
};
for (const [k, v] of Object.entries(pages)) fs.writeFileSync(`bg-${k}.html`, `<!doctype html><html><head><style>${base}</style></head><body><div style="position:relative;width:1920px;height:1080px">${v}</div></body></html>`);
