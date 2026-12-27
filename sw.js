// Primer la xarxa (així sempre es veu l'última llista); si no n'hi ha, la còpia desada.
const C="que-veure-1",BASE=["./","manifest.webmanifest","icones/icona-192.png"];
self.addEventListener("install",e=>{e.waitUntil(caches.open(C).then(c=>c.addAll(BASE)));self.skipWaiting()});
self.addEventListener("activate",e=>e.waitUntil(caches.keys().then(k=>Promise.all(k.filter(x=>x.startsWith("que-veure-")&&x!==C).map(x=>caches.delete(x)))).then(()=>self.clients.claim())));
self.addEventListener("fetch",e=>{
  const u=new URL(e.request.url);
  if(e.request.method!=="GET"||u.origin!==location.origin)return;
  e.respondWith(fetch(e.request).then(r=>{if(r.ok){const c=r.clone();e.waitUntil(caches.open(C).then(x=>x.put(e.request,c)))}return r}).catch(async()=>await caches.match(e.request,{ignoreSearch:true})||(e.request.mode==="navigate"?caches.match("./"):Response.error())));
});
