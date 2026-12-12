import { createHash, timingSafeEqual, createHmac } from 'node:crypto';
const hash = s => createHash('sha256').update(s).digest('hex');
const hmac = (k,s) => createHmac('sha256',k).update(s).digest();
const enc = s => encodeURIComponent(s).replace(/[!'()*]/g,c=>'%'+c.charCodeAt(0).toString(16).toUpperCase());
async function storage(method, objectKey, params={}, extra={}, body='') {
 const {B2_KEY_ID:id,B2_APPLICATION_KEY:secret,B2_REGION:region,B2_BUCKET_NAME:bucket}=process.env;
 if(!id||!secret||!/^us-[a-z]+-\d+$/.test(region||'')||!bucket) throw Error('Storage configuration unavailable');
 const host='s3.'+region+'.backblazeb2.com', path='/'+enc(bucket)+(objectKey?'/'+objectKey.split('/').map(enc).join('/'):'');
 const query=Object.keys(params).sort().map(k=>enc(k)+'='+enc(params[k])).join('&');
 const date=new Date().toISOString().replace(/[:-]|\.\d{3}/g,''), day=date.slice(0,8), payload=hash(body);
 const hs={host,'x-amz-content-sha256':payload,'x-amz-date':date,...extra};
 const names=Object.keys(hs).sort(), headers=names.map(k=>k+':'+hs[k]+'\n').join('');
 const signed=names.join(';'), scope=day+'/'+region+'/s3/aws4_request';
 const canonical=[method,path,query,headers,signed,payload].join('\n');
 const key=hmac(hmac(hmac(hmac('AWS4'+secret,day),region),'s3'),'aws4_request');
 const sig=hmac(key,['AWS4-HMAC-SHA256',date,scope,hash(canonical)].join('\n')).toString('hex');
 const r=await fetch('https://'+host+path+'?'+query,{method,body:method==='PUT'?body:undefined,headers:{...hs,authorization:'AWS4-HMAC-SHA256 Credential='+id+'/'+scope+', SignedHeaders='+signed+', Signature='+sig},signal:AbortSignal.timeout(15000)});
 return r;
}
async function inventory(cursor) {
 const params={'list-type':'2','max-keys':'100'}; if(cursor) params['continuation-token']=cursor;
 const r=await storage('GET',null,params); if(!r.ok) throw Error('Storage request failed: '+r.status);
 const xml=await r.text();
 const decode=s=>s.replace(/&(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);/g,m=>({ '&amp;':'&','&lt;':'<','&gt;':'>','&quot;':'"','&apos;':"'" }[m]??String.fromCodePoint(m[2]==='x'?parseInt(m.slice(3,-1),16):Number(m.slice(2,-1)))));
 const field=(s,k)=>decode(s.match(new RegExp('<'+k+'>([\\s\\S]*?)</'+k+'>'))?.[1]||'');
 return {files:[...xml.matchAll(/<Contents>([\s\S]*?)<\/Contents>/g)].map(m=>({key:field(m[1],'Key'),bytes:Number(field(m[1],'Size')),modified:field(m[1],'LastModified')})),nextCursor:field(xml,'NextContinuationToken')||null};
}

const validKey=k=>typeof k==='string'&&k.length<=512&&/^PDFs\/[a-zA-Z0-9_-]+\.pdf$/.test(k);
const schema=(properties,required)=>({type:'object',properties,required,additionalProperties:false});
const keyProp={type:'string',description:'Exact PDF object key under PDFs/'};
const tools=[
{name:'stat_file',description:'Inspect one PDF object.',inputSchema:schema({key:keyProp},['key']),annotations:{readOnlyHint:true}},
{name:'delete_file',description:'Delete one explicitly authorized PDF object. Does not update Neon. Confirm exact key before calling.',inputSchema:schema({key:keyProp,confirmKey:keyProp},['key','confirmKey']),annotations:{readOnlyHint:false,destructiveHint:true,openWorldHint:true}},
{name:'copy_file',description:'Copy a PDF to a new unused key; preserves source. Does not update Neon.',inputSchema:schema({key:keyProp,destination:keyProp},['key','destination']),annotations:{readOnlyHint:false,destructiveHint:false,openWorldHint:true}},
{name:'upload_pdf',description:'Upload a small base64 PDF (maximum 2 MiB decoded) to a new key. No overwrite.',inputSchema:schema({key:keyProp,base64:{type:'string'}},['key','base64']),annotations:{readOnlyHint:false,destructiveHint:false,openWorldHint:true}}
];
async function manage(name,a){
 if(!validKey(a.key)) throw Error('Invalid PDF key');
 const head=async k=>storage('HEAD',k);
 const absent=async k=>{const r=await head(k);if(r.status!==404)throw Error('Destination not confirmed absent: '+r.status);};
 if(name==='upload_pdf'){
 if(typeof a.base64!=='string'||a.base64.length>2796204||!/^[A-Za-z0-9+/]+={0,2}$/.test(a.base64))throw Error('Invalid or oversized PDF');
 const b=Buffer.from(a.base64,'base64');if(b.length>2097152||b.subarray(0,5).toString()!=='%PDF-')throw Error('Invalid PDF');
 await absent(a.key);const r=await storage('PUT',a.key,{}, {'content-type':'application/pdf','if-none-match':'*'},b);if(!r.ok)throw Error('Upload failed: '+r.status);return {uploaded:a.key};
 }
 const h=await head(a.key);if(!h.ok)throw Error('Source unavailable: '+h.status);
 if(name==='stat_file')return {key:a.key,bytes:Number(h.headers.get('content-length')),etag:h.headers.get('etag'),modified:h.headers.get('last-modified')};
 if(name==='delete_file'){
 if(a.confirmKey!==a.key)throw Error('Exact key confirmation required');
 const r=await storage('DELETE',a.key);if(!r.ok)throw Error('Delete failed: '+r.status);
 if((await head(a.key)).status!==404)throw Error('Deletion not verified');return {deleted:a.key};
 }
 if(name==='copy_file'){
 if(!validKey(a.destination)||a.destination===a.key)throw Error('Invalid destination');
 await absent(a.destination);
 const r=await storage('PUT',a.destination,{}, {'x-amz-copy-source':'/'+enc(process.env.B2_BUCKET_NAME)+'/'+a.key.split('/').map(enc).join('/'),'if-none-match':'*'});
 const xml=await r.text();if(!r.ok||!xml.includes('CopyObjectResult')||xml.includes('<Error>'))throw Error('Copy failed: '+r.status);
 const d=await head(a.destination);if(!d.ok||d.headers.get('content-length')!==h.headers.get('content-length'))throw Error('Copy verification failed');return {copied:a.destination,source:a.key};
 }
 throw Error('Unknown operation');
}

export default async function handler(req,res){
 res.setHeader('Cache-Control','no-store');
 const token=process.env.MCP_ACCESS_TOKEN;
 const supplied=req.headers.authorization||'';
 if(!token||token.length<32||!timingSafeEqual(Buffer.from(hash(supplied)),Buffer.from(hash('Bearer '+token)))) return res.status(401).json({error:'Unauthorized'});
 if(req.method!=='POST') return res.status(405).end();
 const m=req.body;
 if(!m||m.jsonrpc!=='2.0') return res.status(400).end();
 if(m.id===undefined) return res.status(202).end();
 const reply=result=>res.json({jsonrpc:'2.0',id:m.id,result});
 if(m.method==='initialize') return reply({protocolVersion:['2025-03-26','2025-06-18','2025-11-25'].includes(m.params?.protocolVersion)?m.params.protocolVersion:'2025-03-26',capabilities:{tools:{}},serverInfo:{name:'backblaze-manager',version:'0.2.0'}});
 if(m.method==='ping') return reply({});
 if(m.method==='tools/list') return reply({tools:[{name:'list_files',description:'List one page of current storage objects and metadata. Continue using nextCursor until null.',inputSchema:{type:'object',properties:{cursor:{type:'string'}},additionalProperties:false},annotations:{readOnlyHint:true,destructiveHint:false,openWorldHint:true}},...tools]});
 if(m.method==='tools/call'&&m.params?.name==='list_files'){
 try{const cursor=m.params.arguments?.cursor;if(cursor!==undefined&&(typeof cursor!=='string'||cursor.length>4096))throw Error('Invalid cursor');return reply({content:[{type:'text',text:JSON.stringify(await inventory(cursor))}]});}catch(e){return reply({isError:true,content:[{type:'text',text:'Inventory unavailable. Check storage configuration.'}]});}
 }
 if(m.method==='tools/call'&&tools.some(t=>t.name===m.params?.name)){
 try{return reply({content:[{type:'text',text:JSON.stringify(await manage(m.params.name,m.params.arguments||{}))}]});}catch(e){return reply({isError:true,content:[{type:'text',text:String(e.message).slice(0,200)}]});}
 }
 return res.json({jsonrpc:'2.0',id:m.id,error:{code:-32601,message:'Method not found'}});
}
