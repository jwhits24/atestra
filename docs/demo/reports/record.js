// usage: node record.js page.html outdir width height
const {chromium}=require('playwright');const fs=require('fs');
(async()=>{const [page,out,w,h]=process.argv.slice(2);fs.mkdirSync(out,{recursive:true});
const b=await chromium.launch();const p=await b.newPage({viewport:{width:+w,height:+h}});
p.on('pageerror',e=>console.log('ERR',e.message));
await p.goto(page.startsWith('http')?page:'file://'+page);await p.waitForTimeout(400);
const n=await p.evaluate(()=>window.STEPS);let list='';
for(let i=0;i<n;i++){const d=await p.evaluate(i=>window.step(i),i);await p.waitForTimeout(350);
 const f=`f${String(i).padStart(4,'0')}.png`;await p.screenshot({path:`${out}/${f}`});list+=`file '${f}'\nduration ${d/1000}\n`;}
list+=`file 'f${String(n-1).padStart(4,'0')}.png'\n`;fs.writeFileSync(`${out}/concat.txt`,list);await b.close();console.log(n,'frames');})();
