import {createRemoteJWKSet,jwtVerify,SignJWT,importPKCS8} from 'jose';
const project='hadra-aaa89';
const owner='markazululamahadramiyya@gmail.com';
const apiKey='AIzaSyD9SgLP6Mj0lmefZy0BU20sZUoNQWf0jJU';
const keys=createRemoteJWKSet(new URL('https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com'));
const endpoint='https://identitytoolkit.googleapis.com/v1/projects/'+project+'/accounts';
async function accessToken(){
 const sa=JSON.parse(process.env.DARS_AUTH_SERVICE_ACCOUNT||'{}');
 if(sa.project_id!==project||!sa.client_email||!sa.private_key)throw Error('Missing service account');
 const key=await importPKCS8(sa.private_key,'RS256');
 const assertion=await new SignJWT({scope:'https://www.googleapis.com/auth/identitytoolkit'}).setProtectedHeader({alg:'RS256',typ:'JWT'}).setIssuer(sa.client_email).setAudience('https://oauth2.googleapis.com/token').setIssuedAt().setExpirationTime('5m').sign(key);
 const response=await fetch('https://oauth2.googleapis.com/token',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({grant_type:'urn:ietf:params:oauth:grant-type:jwt-bearer',assertion}),signal:AbortSignal.timeout(10000)});
 const data=await response.json();if(!response.ok||!data.access_token)throw Error('OAuth exchange failed');return data.access_token;
}
async function identityCall(suffix,body,token){const r=await fetch(endpoint+suffix+'?key='+apiKey,{method:'POST',headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'},body:JSON.stringify(body),signal:AbortSignal.timeout(10000)});const j=await r.json();if(!r.ok)throw Error('Identity operation failed');return j}
export default async function handler(req,res){
 res.setHeader('Cache-Control','no-store');const fail=(status,error)=>res.status(status).json({error});if(req.method!=='POST')return fail(405,'POST required.');
 const token=req.headers.authorization?.match(/^Bearer (\S+)$/)?.[1];if(!token)return fail(401,'Sign in as owner.');
 try{const {payload:c}=await jwtVerify(token,keys,{algorithms:['RS256'],issuer:'https://securetoken.google.com/'+project,audience:project,requiredClaims:['sub','exp','iat','auth_time']});const now=Date.now()/1000;
 if(!c.sub||c.iat>now||c.auth_time>now||now-c.auth_time>12*3600||c.firebase?.sign_in_provider!=='google.com'||c.email_verified!==true||String(c.email).toLowerCase()!==owner)return fail(403,'Only the owner may create or reset student logins. Sign in again if necessary.');}catch{return fail(401,'Could not verify owner login. Sign in again.')}
 // Renumbering keeps the UID and password; only the register-derived email is changed.
 const operation=req.body?.action;
 if(operation==='rename'||operation==='rename-check'){
  const {reg,newReg,uid}=req.body||{};
  if(typeof reg!=='string'||!/^MUD\d{3}$/.test(reg)||typeof newReg!=='string'||!/^MUD\d{3}$/.test(newReg)||reg===newReg||typeof uid!=='string'||!/^[a-zA-Z0-9_-]{1,128}$/.test(uid))return fail(400,'Invalid register change.');
  if(!process.env.DARS_AUTH_SERVICE_ACCOUNT)return fail(503,'Configure DARS_AUTH_SERVICE_ACCOUNT in Vercel and redeploy.');
  const oldEmail='reg-'+reg.toLowerCase()+'@students.hadra-aaa89.invalid',newEmail='reg-'+newReg.toLowerCase()+'@students.hadra-aaa89.invalid';
  try{
   const oauth=await accessToken();
   const users=(await identityCall(':lookup',{localId:[uid]},oauth)).users||[],u=users[0];
   if(users.length!==1||u.localId!==uid||u.disabled||u.providerUserInfo?.some(p=>p.providerId!=='password')||![oldEmail,newEmail].includes(u.email))return fail(409,'UID does not match the expected student password account. Check Firebase Authentication.');
   const target=(await identityCall(':lookup',{email:[newEmail]},oauth)).users||[];
   if(target.some(v=>v.localId!==uid)||target.length>1)return fail(409,'New register number already has a different Firebase account.');
   if(operation==='rename'&&u.email!==newEmail){
    const changed=await identityCall(':update',{localId:uid,email:newEmail,emailVerified:false},oauth);
    if(changed.localId!==uid||changed.email!==newEmail)throw Error('Unconfirmed email change');
   }
   return res.status(200).json({uid,reg:newReg});
  }catch{return fail(502,'Register change not confirmed. Check Firebase Authentication and retry the pending change.')}
 }
 if(operation==='check'){
  const {reg,uid}=req.body||{};
  if(typeof reg!=='string'||!/^MUD\d{3}$/.test(reg)||typeof uid!=='string'||!/^[a-zA-Z0-9_-]{1,128}$/.test(uid))return fail(400,'Invalid student identity.');
  if(!process.env.DARS_AUTH_SERVICE_ACCOUNT)return fail(503,'Configure DARS_AUTH_SERVICE_ACCOUNT in Vercel and redeploy.');
  try{const oauth=await accessToken();const email='reg-'+reg.toLowerCase()+'@students.hadra-aaa89.invalid';const users=(await identityCall(':lookup',{email:[email]},oauth)).users||[];const u=users[0];return res.status(200).json({available:users.length===1&&u.localId===uid&&!u.disabled&&!u.providerUserInfo?.some(p=>p.providerId!=='password')})}catch{return fail(502,'Could not check Firebase login. Verify service account and try again.')}
 }
 if(operation!=null&&operation!=='activate')return fail(400,'Invalid account operation.');
 const {reg,student,dob,uid='',reset}=req.body||{};if(typeof reg!=='string'||!/^MUD\d{3}$/.test(reg)||typeof student!=='string'||!student.trim()||student.length>100||typeof uid!=='string'||(uid&&!/^[a-zA-Z0-9_-]{1,128}$/.test(uid))||typeof reset!=='boolean'||typeof dob!=='string'||!/^\d{4}-\d{2}-\d{2}$/.test(dob))return fail(400,'Invalid register number, name or DOB.');
 const date=new Date(dob+'T00:00:00Z');if(!Number.isFinite(date.getTime())||date.toISOString().slice(0,10)!==dob||date.getUTCFullYear()<1900||date.getTime()>Date.now())return fail(400,'Enter the real, valid date of birth.');
 if(!process.env.DARS_AUTH_SERVICE_ACCOUNT)return fail(503,'Configure DARS_AUTH_SERVICE_ACCOUNT in Vercel and redeploy.');
 const email='reg-'+reg.toLowerCase()+'@students.hadra-aaa89.invalid';const [y,m,d]=dob.split('-');const password=d+m+y;
 try{
  const oauth=await accessToken();const users=(await identityCall(':lookup',{email:[email]},oauth)).users||[];
  if(users.length>1)return fail(409,'Duplicate account. Check Firebase Authentication.');
  const user=users[0];if(operation==='activate'&&(user||uid))return fail(409,'A Firebase account already exists for this register number. Check it and link the existing UID rather than resetting it.');if(uid&&(!user||user.localId!==uid))return fail(409,'Existing UID does not match this register alias. Use the private migration guide; do not create a duplicate.');
  if(user){if(user.disabled)return fail(409,'Existing account is disabled. Review it in Firebase Authentication.');if(user.providerUserInfo?.some(p=>p.providerId!=='password'))return fail(409,'Existing account uses another provider. Do not reset it here.');if(reset)await identityCall(':update',{localId:user.localId,password},oauth);return res.status(200).json({uid:user.localId})}
  if(!reset)return fail(409,'Account is missing. Choose activate login.');const created=await identityCall('',{email,password,displayName:student.trim()},oauth);if(!created.localId)throw Error('No account ID returned');return res.status(201).json({uid:created.localId});
 }catch{return fail(502,'Account operation not confirmed. Verify Firebase Auth permissions, password policy and the service account. Check the account before retrying.')}
}
