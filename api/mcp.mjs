import { createHash, timingSafeEqual, createHmac } from 'node:crypto';
const hash = s => createHash('sha256').update(s).digest('hex');
const hmac = (k,s) => createHmac('sha256',k).update(s).digest();
const enc = s => encodeURIComponent(s).replace(/[!'()*]/g,c=>'%'+c.charCodeAt(0).toString(16).toUpperCase());
async function inventory(cursor) {
 const {B2_KEY_ID:id,B2_APPLICATION_KEY:secret,B2_REGION:region,B2_BUCKET_NAME:bucket}=process.env;
 if(!id||!secret||!/^us-[a-z]+-\d+$/.test(region||'')||!bucket) throw Error('Storage configuration unavailable');
 const host='s3.'+region+'.backblazeb2.com', path='/'+enc(bucket);
 const params={'list-type':'2','max-keys':'100'};
 if(cursor) params['continuation-token']=cursor;
 const query=Object.keys(params).sort().map(k=>enc(k)+'='+enc(params[k])).join('&');
 const date=new Date().toISOString().replace(/[:-]|\.\d{3}/g,''), day=date.slice(0,8), payload=hash('');
 const headers='host:'+host+'\nx-amz-content-sha256:'+payload+'\nx-amz-date:'+date+'\n';
 const signed='host;x-amz-content-sha256;x-amz-date', scope=day+'/'+region+'/s3/aws4_request';
 const canonical=['GET',path,query,headers,signed,payload].join('\n');
 const key=hmac(hmac(hmac(hmac('AWS4'+secret,day),region),'s3'),'aws4_request');
 const sig=hmac(key,['AWS4-HMAC-SHA256',date,scope,hash(canonical)].join('\n')).toString('hex');
 const r=await fetch('https://'+host+path+'?'+query,{headers:{'x-amz-date':date,'x-amz-content-sha256':payload,authorization:'AWS4-HMAC-SHA256 Credential='+id+'/'+scope+', SignedHeaders='+signed+', Signature='+sig},signal:AbortSignal.timeout(15000)});
 if(!r.ok) throw Error('Storage request failed: '+r.status);
 const xml=await r.text();
 const decode=s=>s.replace(/&(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);/g,m=>({ '&amp;':'&','&lt;':'<','&gt;':'>','&quot;':'"','&apos;':"'" }[m]??String.fromCodePoint(m[2]==='x'?parseInt(m.slice(3,-1),16):Number(m.slice(2,-1)))));
 const field=(s,k)=>decode(s.match(new RegExp('<'+k+'>([\\s\\S]*?)</'+k+'>'))?.[1]||'');
 return {files:[...xml.matchAll(/<Contents>([\s\S]*?)<\/Contents>/g)].map(m=>({key:field(m[1],'Key'),bytes:Number(field(m[1],'Size')),modified:field(m[1],'LastModified')})),nextCursor:field(xml,'NextContinuationToken')||null};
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
 if(m.method==='initialize') return reply({protocolVersion:['2025-03-26','2025-06-18','2025-11-25'].includes(m.params?.protocolVersion)?m.params.protocolVersion:'2025-03-26',capabilities:{tools:{}},serverInfo:{name:'backblaze-readonly',version:'0.1.0'}});
 if(m.method==='ping') return reply({});
 if(m.method==='tools/list') return reply({tools:[{name:'list_files',description:'List one page of current storage objects and metadata. Continue using nextCursor until null.',inputSchema:{type:'object',properties:{cursor:{type:'string'}},additionalProperties:false},annotations:{readOnlyHint:true,destructiveHint:false,openWorldHint:true}}]});
 if(m.method==='tools/call'&&m.params?.name==='list_files'){
 try{const cursor=m.params.arguments?.cursor;if(cursor!==undefined&&(typeof cursor!=='string'||cursor.length>4096))throw Error('Invalid cursor');return reply({content:[{type:'text',text:JSON.stringify(await inventory(cursor))}]});}catch(e){return reply({isError:true,content:[{type:'text',text:'Inventory unavailable. Check storage configuration.'}]});}
 }
 return res.json({jsonrpc:'2.0',id:m.id,error:{code:-32601,message:'Method not found'}});
}
