import {createRemoteJWKSet,jwtVerify} from 'jose';
import {randomUUID} from 'node:crypto';
import sharp from 'sharp';
const project='hadra-aaa89';
const keys=createRemoteJWKSet(new URL('https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com'));
const repo='BUSA2023/Hadraiya';
async function authorize(token){
 const {payload:c}=await jwtVerify(token,keys,{algorithms:['RS256'],issuer:'https://securetoken.google.com/'+project,audience:project,requiredClaims:['sub','exp','iat','auth_time']});
 const now=Date.now()/1000;
 if(!c.sub||c.sub.length>128||c.iat>now||c.auth_time>now||c.firebase?.sign_in_provider!=='google.com'||c.email_verified!==true||!c.email)return false;
 const email=c.email.toLowerCase();
 if(email==='markazululamahadramiyya@gmail.com')return true;
 if(email.includes('/')||!email.includes('@'))return false;
 const check=await fetch('https://firestore.googleapis.com/v1/projects/'+project+'/databases/(default)/documents/darsGoogleAdmins/'+encodeURIComponent(email),{headers:{Authorization:'Bearer '+token},signal:AbortSignal.timeout(7000)});
 return check.ok&&(await check.json()).fields?.active?.booleanValue===true;
}
export default async function handler(req,res){
 res.setHeader('Cache-Control','no-store');
 const fail=(status,error)=>res.status(status).json({error});
 if(req.method!=='POST')return fail(405,'POST required.');
 const token=req.headers.authorization?.match(/^Bearer (\S+)$/)?.[1];
 if(!token)return fail(401,'Sign in again.');
 try{if(!await authorize(token))return fail(403,'Approved Google admin required.')}catch{return fail(401,'Could not verify access. Sign in again.')}
 if(!process.env.HADRAIYA_UPLOAD_TOKEN)return fail(503,'Configure HADRAIYA_UPLOAD_TOKEN in the admin Vercel project and redeploy.');
 const {kind,image}=req.body||{};
 if(!['usthad','gallery','highlight','logo','hero'].includes(kind)||typeof image!=='string'||image.length>3000000||!/^data:image\/(jpeg|png);base64,/.test(image))return fail(400,'Select a smaller JPEG or PNG.');
 let bytes;
 try{
  const src=sharp(Buffer.from(image.split(',')[1],'base64'),{limitInputPixels:4000000,failOn:'warning'});
  const info=await src.metadata();
  if(!['jpeg','png'].includes(info.format)||info.pages>1)throw Error();
  bytes=await src.resize({width:1600,height:1600,fit:'inside',withoutEnlargement:true}).webp({quality:88}).toBuffer();
 }catch{return fail(400,'Could not process this image.')}
 const path='images/'+kind+'/'+randomUUID()+'.webp';
 try{
 const result=await fetch('https://api.github.com/repos/'+repo+'/contents/'+path,{
 method:'PUT',redirect:'error',signal:AbortSignal.timeout(18000),
 headers:{Authorization:'Bearer '+process.env.HADRAIYA_UPLOAD_TOKEN,'User-Agent':'Dars-photo-publisher',Accept:'application/vnd.github+json','Content-Type':'application/json'},
 body:JSON.stringify({branch:'main',message:'Add public '+kind+' image',content:bytes.toString('base64')})});
 if(!result.ok)return fail(502,'GitHub rejected the upload ('+result.status+'). Check the token, branch and repository permissions.');
 return res.status(201).json({url:'https://raw.githubusercontent.com/'+repo+'/main/'+path});
 }catch{return fail(502,'Upload unconfirmed. Check GitHub before retrying.')}
}
