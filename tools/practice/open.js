// Opens a folder of records in Trawl as the website would, prints what stands out, and writes all of it to a file.
//   node --max-old-space-size=6000 tools/practice/open.js <folder> <out.json>
// Findings that Trawl calls ordinary are only in the file. The first number is the weight: 3 is the strongest.
const path=require("path"),fs=require("fs"),root=path.join(__dirname,"..",".."),[dir,out]=process.argv.slice(2);if(!out){console.error("Give the folder and a file to write to.");process.exit(2)}global.window={};global.self=global;
for(const n of ["patterns.js","worker.js","unpack.js","hashes.js","fieldnotes.js"])try{require(path.join(root,"docs",n))}catch(e){console.log(n,e.message)}
const rd=path.join(root,"docs/evidence");for(const f of fs.readdirSync(rd).sort())if(f.endsWith(".js"))require(path.join(rd,f));
const fresh=f=>new Function("return ("+f+")()")();global.TRAWL_READ={};for(const[k,r]of Object.entries(window.TRAWL_READERS))global.TRAWL_READ[k]=fresh(r);
global.TRAWL_OPEN=fresh(window.TRAWL_UNPACK);global.TRAWL_HASHES=window.TRAWL_HASHES||null;
const R=window.JEB_RULES,on=new Set(R.defaultRegions),keep=x=>!x.region||on.has(x.region),rules={...R,patterns:R.patterns.filter(keep),detectors:R.detectors.filter(keep),folderDetectors:R.folderDetectors.filter(keep)};
const files=[];(function walk(d){for(const e of fs.readdirSync(d,{withFileTypes:true})){const p=path.join(d,e.name);if(e.isDirectory())walk(p);else{const s=fs.statSync(p);files.push({file:new File([fs.readFileSync(p)],e.name,{lastModified:s.mtimeMs}),path:path.relative(dir,p)})}}})(dir);
let id=0,loaded;const w=new Map(),ask=(type,a)=>new Promise((ok,no)=>{w.set(++id,[ok,no]);global.onmessage({data:{...a,type,id}})});
global.postMessage=d=>{if(d.type==="error")throw Error(d.message);if(d.type==="done")loaded(d);if(d.id&&w.has(d.id)){const[ok,no]=w.get(d.id);w.delete(d.id);d.error?no(Error(d.error)):ok(d.result)}};
(async()=>{const t0=Date.now();const done=await new Promise(ok=>{loaded=ok;window.JEB_WORKER();global.onmessage({data:{type:"load",files,rules,includeDeleted:false}})});
console.log("opened",files.length,"files in",(Date.now()-t0)/1000,"s");
const ev=await ask("evidence",{}),f=await ask("findings",{});fs.writeFileSync(out,JSON.stringify({done,ev,f}));
const rule=new Map(f.catalogue.rules.map(r=>[r.id,r])),n=new Map();for(const x of f.findings){const k=x.rule+"|"+(x.calm?"calm":"");n.set(k,[...(n.get(k)||[]),x])}
console.log("not read:",JSON.stringify(ev.failed));console.log("findings",f.findings.length,"standing",f.findings.filter(x=>!x.calm).length,"strong standing",f.findings.filter(x=>!x.calm&&rule.get(x.rule).weight===3).length);
for(const[k,l]of [...n].sort((a,b)=>rule.get(b[1][0].rule).weight-rule.get(a[1][0].rule).weight||b[1].length-a[1].length)){const[r,c]=k.split("|");if(!c)console.log(rule.get(r).weight,l.length,r,"|",rule.get(r).name||rule.get(r).title,"|",l.slice(0,3).map(x=>x.when+" "+[x.folder&&x.folder+"\\"+x.name,x.event&&[x.event.what,x.event.who,x.event.detail].filter(Boolean).join(", ")].filter(Boolean).join(": ")).join(" ;; ").slice(0,420))}
process.exit(0)})().catch(e=>{console.error(e);process.exit(1)});
