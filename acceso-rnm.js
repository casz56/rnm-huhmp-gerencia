'use strict';
(() => {
 const id=s=>document.getElementById(s), form=id('entrada'), keyBox=id('llave'), go=id('abrir'), line=id('estado');
 const extract=s=>s.trim().match(/(?:^|#acceso=)([\w-]{43})$/)?.[1];
 function openLink(){
  const fragment=location.hash;
  if(!fragment.startsWith('#acceso='))return;
  history.replaceState(null,'',location.pathname+location.search);
  start(fragment);
 }
 const decode=new TextDecoder(), read=b=>decode.decode(b);
 const types={pdf:'application/pdf',zip:'application/zip',xlsx:'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',pptx:'application/vnd.openxmlformats-officedocument.presentationml.presentation',csv:'text/csv;charset=UTF-8',js:'text/javascript',md:'text/markdown',html:'text/html'};
 const sha=async b=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',b)),a=>a.toString(16).padStart(2,'0')).join('');
 function status(text,alert=false){line.textContent=text;line.className=alert?'error':''}
 async function runScript(uri){
  return new Promise((resolve,reject)=>{const s=document.createElement('script');s.onload=resolve;s.onerror=reject;s.src=uri;document.head.append(s)})
 }
 function wire(files){
  function connect(a){
   const href=a.getAttribute('href')||'', name=href.split('#')[0];
   if(!files.has(name))return;
   a.dataset.archivo=name;a.href=files.get(name)+href.slice(name.length);
   if(a.hasAttribute('download'))a.download=name;
  }
  const follow=n=>{if(n.nodeType!==1)return;if(n.matches('a[href]'))connect(n);n.querySelectorAll('a[href]').forEach(connect)};
  follow(document.body);
  const o=new MutationObserver(ms=>ms.forEach(m=>m.addedNodes.forEach(follow)));
  o.observe(document.body,{childList:true,subtree:true});
 }
 async function start(raw){
  if(go.disabled)return;
  const value=extract(raw);keyBox.value='';
  if(!value){status('La clave está incompleta. Pegue el enlace privado completo o los 43 caracteres de la clave.',true);keyBox.focus();return}
  if(!window.crypto?.subtle){status('Abra el sitio en una conexión HTTPS desde un navegador actualizado.',true);return}
  go.disabled=keyBox.disabled=true;
  let phase='network';
  try{
   const key=await crypto.subtle.importKey('raw',Uint8Array.from(atob(value.replaceAll('-','+').replaceAll('_','/')+'='),c=>c.charCodeAt(0)),'AES-GCM',false,['decrypt']);
   status('Descargando los documentos protegidos (16 MB)…');
   const res=await fetch('entrega-281226.bin',{credentials:'omit',redirect:'error'});
   if(!res.ok)throw Error();
   const sealed=new Uint8Array(await res.arrayBuffer());
   if(await sha(sealed)!=='ac7bffab4dd3256b62a4f66f237b49368b2d721da43074d3b251472019d2c3c0')throw Error();
   phase='key';status('Comprobando la clave de acceso…');
   const decrypted=await crypto.subtle.decrypt({name:'AES-GCM',iv:sealed.slice(0,12)},key,sealed.subarray(12));
   phase='files';status('Comprobando los siete entregables…');
   const bytes=new Uint8Array(decrypted),end=bytes.indexOf(10), list=JSON.parse(read(bytes.subarray(0,end))), files=new Map();
   let i=end+1, html;
   for(const [name,length,hash]of list){
    const segment=bytes.subarray(i,i+length);i+=length;
    if(await sha(segment)!==hash)throw Error();
    if(name==='index.html')html=read(segment);
    else files.set(name,URL.createObjectURL(new File([segment],name,{type:types[name.split('.').at(-1)]})));
   }
   if(!html||i!==bytes.length||files.size!==32)throw Error();
   const style=document.createElement('link');style.rel='stylesheet';style.href='estilo.css?v=281226';
   await new Promise((ok,fail)=>{style.onload=ok;style.onerror=fail;document.head.append(style)});
   const body=new DOMParser().parseFromString(html,'text/html').body;
   body.querySelectorAll('script,noscript').forEach(el=>el.remove());
   window.removeEventListener('hashchange',openLink);
   document.body.replaceWith(document.adoptNode(body));
   const exit=document.createElement('button');exit.textContent='Cerrar consulta';exit.id='cerrar-rnm';
   exit.onclick=()=>{files.forEach(u=>URL.revokeObjectURL(u));location.replace(location.pathname+'?v=281226')};
   document.querySelector('footer').append(exit);
   wire(files);
   await runScript(files.get('datos.js'));await runScript(files.get('app.js'));
  } catch{
   let message=phase==='network'?'No se completó la descarga. Revise la conexión y vuelva a abrir su enlace.':phase==='key'?'La clave no corresponde a esta edición. Compruebe el enlace privado.':'No se pudieron verificar los archivos de esta edición. Vuelva a abrir el enlace.';
   if(!line.isConnected){document.body.textContent=message;return}
   status(message,true);go.disabled=keyBox.disabled=false;keyBox.focus();
  }
 }
 form.addEventListener('submit',e=>{e.preventDefault();start(keyBox.value)});
 window.addEventListener('hashchange',openLink);
 openLink();
})();
