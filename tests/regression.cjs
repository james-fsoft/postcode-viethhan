const fs=require('node:fs'),path=require('node:path'),vm=require('node:vm'),assert=require('node:assert/strict');
const root=path.resolve(__dirname,'..'),source=fs.readFileSync(path.join(root,'server.js'),'utf8');
const routes=new Map();const app={set(){},use(){},get(p,...f){routes.set('GET '+p,f)},post(p,...f){routes.set('POST '+p,f)}};
const express=()=>app;express.json=()=>()=>{};express.urlencoded=()=>()=>{};
const env={NODE_ENV:'test',USERS:'vhpro:test-password,vc24a:test-password,vc11:test-password,VC12:test-password,VC24:test-password,user1:test-password,unrelated:test-password,operator:test-password',SHIPPING_USERS:'operator',SESSION_SECRET:'test-only-not-production'};
const sandbox={require:(name)=>{if(name==='dotenv')return{config(){}};if(name==='express')return express;if(name==='cookie-parser')return()=>()=>{};if(name==='jsonwebtoken')return{verify(t){if(!t)throw Error('no token');return {username:t}},sign(p){return p.username}};return require(name)},process:{env},module:{exports:{}},__dirname:root,Buffer,URL,console:{log(){},error(){},warn(){}},setTimeout,clearTimeout};
vm.createContext(sandbox);vm.runInContext(source+'\n;globalThis.__test={verifyPassword,isVC24,isOps,isShippingViewer,canShipping,userFromReq,getPlan,gzPack,gzUnpack};',sandbox);
const t=sandbox.__test;
async function invoke(method,route,user,body={}){let f=routes.get(method+' '+route);assert(f,'Missing route '+route);let r={code:200,redirected:null,body:null,set(){return this},type(){return this},status(x){this.code=x;return this},clearCookie(){return this},cookie(){return this},redirect(x){this.redirected=x;this.code=302;return this},send(x){this.body=x;return this},json(x){this.body=x;return this},sendFile(x){this.body=fs.readFileSync(x,'utf8');return this}};let req={cookies:user?{vh_token:user}:{},headers:{accept:'application/json'},body};let i=0,pending=[];let next=()=>{let fn=f[i++];if(fn){let x=fn(req,r,next);if(x&&typeof x.then==='function')pending.push(x)}};next();await Promise.all(pending);return r}
(async()=>{
for(const u of ['vc11','VC12','VC24']){assert(t.canShipping(u));assert(!t.isVC24(u));assert.equal((await invoke('GET','/shipping',u)).code,200);assert.equal((await invoke('GET','/vc24/ke-toan',u)).code,302);assert.equal((await invoke('GET','/api/cargoledger/state',u)).code,403);assert.equal((await invoke('GET','/vc24/cargoledger/data.json',u)).code,403)}
for(const u of ['vhpro','vc24a']){assert(t.canShipping(u));assert(t.isVC24(u));assert.equal((await invoke('GET','/vc24/ke-toan',u)).code,200);assert.equal((await invoke('GET','/vc24/cargoledger',u)).code,200);assert.equal((await invoke('GET','/api/cargoledger/state',u)).code,200)}
assert(!t.canShipping('unrelated'));assert(!t.canShipping('user1'));assert(!await t.verifyPassword('user1','test-password'));assert(await t.verifyPassword('vc11','test-password'));assert(!await t.verifyPassword('vc11','incorrect'));
assert.equal((await invoke('GET','/shipping',null)).code,401);assert.equal((await invoke('GET','/shipping','user1')).code,401);
for(const route of ['/api/cargoledger/saved','/api/cargoledger/db','/api/cargoledger/db/reset']){assert.equal((await invoke('POST',route,null)).code,401);assert.equal((await invoke('POST',route,'vc11')).code,403)}
assert.equal((await invoke('GET','/vc24/cargoledger/data.json','unrelated')).code,403);
let seed=JSON.parse(fs.readFileSync(path.join(root,'views/cargoledger-data.json'),'utf8'));assert(seed.packages.every(p=>p.hawb.startsWith('DEMO-')));
let accounting=fs.readFileSync(path.join(root,'views/ketoan.html'),'utf8');assert(accounting.includes('Thu tiền đơn này'));assert(accounting.includes('payFromEdit'));assert(source.includes('pro10k'));assert(source.includes('vc24:ketoan:orders'));
console.log('PASS: '+routes.size+' routes, 3 shipping-only roles, 2 VC24 roles, invalid/disabled/guest auth, protected cargo reads/writes, synthetic seed, accounting payment and pro10k retained. No production Redis connected.');
const h=fs.readFileSync(path.join(root,'views/shipping.html'),'utf8');
const review=h.slice(h.indexOf('function normalizeReviewText'),h.indexOf('let excelReviewLibrary'));
const reviewContext=vm.createContext({});vm.runInContext(review,reviewContext);
const cell=text=>({text});const a1=cell(' Seoul  123 '),a2=cell('seoul123'),a3=cell('BUSAN'),a4=cell('seoul 123');
const k1=cell('MILK POWDER'),k2=cell('MILKMAN'),k3=cell('C++'),k4=cell('AC (X)'),k5=cell('ABCD'),header=cell('MILK');
const row=(n,a,values)=>({n,getCell:()=>a,eachCell:f=>[a,...values].forEach(f)});
const sheet=rs=>({eachRow:f=>rs.forEach(r=>f(r,r.n))});
const book={eachSheet:f=>[sheet([row(1,header,[]),row(2,a1,[k1,k2]),row(3,a3,[k3,k4,k5]),row(4,a2,[])]),sheet([row(1,cell('HEADER'),[]),row(2,a4,[])])].forEach(f)};
assert.deepEqual(Array.from(reviewContext.markShippingWorkbook(book,15,'MILK, C++, AC (X), A.B')),[3,1,3]);
for(const c of [a1,a2,a4])assert.equal(c.fill.fgColor.argb,'FFFFE082');for(const c of [k1,k3,k4])assert.equal(c.fill.fgColor.argb,'FFFFC9DA');assert(!k2.fill&&!k5.fill&&!header.fill);
console.log('PASS: Excel review - duplicate addresses across sheets, keyword boundaries, literal regex symbols, excluded headers.');

})().catch(e=>{console.error(e);process.exit(1)})
