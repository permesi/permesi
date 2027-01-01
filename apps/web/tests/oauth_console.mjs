// Browser smoke tests for the compiled console against isolated API fixtures.
// This verifies UI behavior and request contracts; real access and security validation
// remains covered by the backend PostgreSQL integration tests. Requires Node 22+
// (built-in WebSocket) and Chromium. No dev sessions or database data are used.

import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import {spawn} from 'node:child_process';
import assert from 'node:assert/strict';
import {createBrowserWorkspace,devToolsListUrl,devToolsReady} from './browser_files.mjs';
import {checkSecuritySettings} from './security_settings.mjs';
import {checkProviderConnection, checkProviderChoice, checkProviderSettings, checkProviderSignIn, checkApplicationRules, checkWithoutPassword, checkSignOutPerson, knownProviders, providerReply} from './providers.mjs';
import {checkManyProviders, checkServerRules, checkServers, serverReply} from './servers.mjs';
import {checkRegistrationCard, checkSignupSettings, emailRegistrationSetting, registrationReply} from './email_registration.mjs';
import {checkMachines, machineReply} from './machines.mjs';
import {checkFreshSignIn, demandReply} from './fresh_sign_in.mjs';
import {checkOutdatedScopes, replaceScopes} from './client_scopes.mjs';
import {checkMonitor, flowReply, monitorInfra, monitorReply} from './monitor.mjs';
import {requestLimitsReply} from './traffic.mjs';
import {checkUsers, findUsers} from './users.mjs';
import {checkPasskeyRegistration, checkPasskeySignIn, passkeyReply} from './passkeys.mjs';
const webRoot = path.resolve(import.meta.dirname, '..');
const root = process.env.PERMESI_WEB_TEST_DIST
  ? path.resolve(process.env.PERMESI_WEB_TEST_DIST)
  : path.join(webRoot, 'dist');
assert(fs.existsSync(path.join(root, 'index.html')), 'Run just web-build first');
const app='11111111-1111-4111-8111-111111111111';
const clientId='22222222-2222-4222-8222-222222222222';
const base=`/v1/applications/${app}`;
const route=`/console/applications/${app}`;
const time='2026-10-05T07:04:00Z';
let clients=[];
const personId='33333333-3333-4333-8333-333333333333';
// Applications the fixture API holds; `application` is the one the console works on.
let application=null, manyApplications=false, people=[], denyNextDelete=false;
let accountDeletion=[]; // what the server refuses first; an empty list deletes
let requireRecentApplicationAuthentication=false, refuseCreation=false, loseCreation=false;
const newApplication=(name,access)=>({id:app,name,access,audience:`https://issuer.example.test/apps/${app}`,created_at:time,updated_at:time,disabled_at:null});
const grantId='44444444-4444-4444-8444-444444444444';
const profileId='a4ce5e44-b738-48dd-8c2e-0eb930aa0c8b';
const publicId='b5df6f55-c849-49ee-9d3f-1fc041bb1d9c';
let failNextPublicProfileGet=false;
const usernameChanges=[];let usernameWithdrawn=null,usernameState={username:'older-name',profile_version:3,last_withdrawal:null};
const pictureChanges=[];let pictureStatus=200,avatarUploads='allowed',avatarRemovedAt=null,picture={avatar_version:'99999999-9999-4999-8999-999999999999',public_url:'https://avatars.example.test/a/fixture?s=512',uploads_blocked:false,blocked_images:[],last_removed_at:null,last_reason:null};
let networkLimitsStatus=200;const networkChanges=[];const networkLimits={requests:[{network:'192.0.2.10',country:'ES',asn:64500,note:'<img src=x onerror=alert(1)> 40 people',created_at:'2026-01-01T00:00:00Z'}],blocked:[{network:'192.0.2.10',country:'ES',asn:64500,action:'login',times:3,blocked_until:'2026-01-01T00:00:00Z',blocked:true},{network:'2001:db8:1::/48',country:null,asn:null,action:'signup',times:1,blocked_until:'2026-01-01T00:00:00Z',blocked:true}],raised:[],banned:[]};
let humanCheck={configured:false,mode:'automatic',automatic_after:null},humanCheckStatus=200;const humanCheckChanges=[];
let userImagesOn=true,userImagesStatus=200;const userImageChanges=[];
let hasConfig=true;
let publicProfile={
 state:'uninitialized',
 public_id:null,
 username:null,
 profile_public:false,
 avatar_public:false,
 has_avatar:false,
 avatar_version:null,
 headline:null,
 bio:null,
 location:null,
 website_url:null,
 links:[],
 visibility:{display_name:'public',avatar:'public',headline:'private',bio:'private',location:'private',website:'private',links:'private'},
 profile_version:0,
 username_quarantine_days:90,
 username_changed_at:null,
 updated_at:time,
};
const buildPublicUrls=(originBase)=>publicProfile.state==='initialized'?({
 profile:publicProfile.username?`${originBase}/${publicProfile.username}`:null,
 stable_profile:`${originBase}/${publicId}`,
 stable_profile_json:`${originBase}/${publicId}/profile.json`,
 stable_vcard:`${originBase}/${publicId}/vcard`,
 stable_avatar:`${originBase}/a/${publicId}?s=128`,
}):null;
const buildPublicDto=(originBase)=>({
 version:'1',
 public_id:publicId,
 ...(publicProfile.username?{username:publicProfile.username}:{}),
 profile_url:`${originBase}/${publicId}`,
 display_name:publicProfile.visibility.display_name==='public'?(profileDisplayName??'Fixture User'):null,
 avatar_url:(publicProfile.avatar_public&&publicProfile.visibility.avatar==='public')?`${originBase}/a/${publicId}?s=256`:null,
 headline:publicProfile.visibility.headline==='public'?publicProfile.headline:null,
 bio:publicProfile.visibility.bio==='public'?publicProfile.bio:null,
 location:publicProfile.visibility.location==='public'?publicProfile.location:null,
 website:publicProfile.visibility.website==='public'?publicProfile.website_url:null,
 links:publicProfile.visibility.links==='public'?publicProfile.links:[],
 updated_at:publicProfile.updated_at,
});
const fallbackAvatarSvg='<svg xmlns="http://www.w3.org/2000/svg" width="128" height="128" viewBox="0 0 128 128"><rect width="128" height="128" rx="64" fill="#0f172a"/><text x="64" y="76" text-anchor="middle" fill="#ffffff" font-size="48" font-family="sans-serif">N</text></svg>';
let sessionIsOperator=false,bootstrapOpen=false;let infraStatus=200;const infraAuthorization=[];
let lastLogin=time, loginTrackingComplete=true;
let savedGrants=[{id:grantId,client_id:clientId,client_name:'Jobs reader',application_name:'Jobs application',scopes:['openid','profile','jobs:read','runs:read'],created_at:time}];
let profileDisplayName=null, profileLocale=null;
let activeSessions=[
 {id:'66666666-6666-4666-8666-666666666666',created_at:time,last_seen_at:time,expires_at:'2026-10-12T07:04:00Z',current:true},
 {id:'77777777-7777-4777-8777-777777777777',created_at:time,last_seen_at:null,expires_at:'2026-10-12T07:04:00Z',current:false},
 {id:'88888888-8888-4888-8888-888888888888',created_at:time,last_seen_at:null,expires_at:'2026-10-12T07:04:00Z',current:false}
];
let return404NextSessionRevoke=false;
let registry=['openid','profile','email','address','phone','offline_access'].map((name,i)=>({id:`system-${i}`,application_id:app,name,description:`OIDC ${name} scope`,kind:'protocol',created_at:time,updated_at:time}));
let redirects=[], allowed=[], requireRecentClientAuthentication=false;
const allowedStore={get:()=>allowed,set:scopes=>{allowed=scopes;}};
let secrets=[], secretSequence=0, delaySecretIssue=false, loseNextSecretResponse=false;
let sessionKind='full',sessionAccount='password';
let sessionUser=null;
let publicKeys=[],keyVisibility={ssh:'private',gpg:'private'},requireRecentKeyAuthentication=false;
let exhaustMfaChallenge=false;let lockTotpCodes=false;
let mutationForbidden=false;
let denyNextLifecycle=false;
const requests=[];
const fixtureFailures=[];
// Permesi refuses an admission token that was requested for another step. The purposes that were used.
const admittedFor=new Set();
const purposeOf=path=>[['signup',/^\/v1\/auth\/(opaque\/signup\/|verify-email$|resend-verification$)/],['reset',/^\/v1\/auth\/opaque\/password-reset\//],['account',/^\/v1\/(auth\/opaque\/(reauth|password)\/|me\/webauthn\/)/],['limit',/^\/v1\/auth\/network-limit-requests$/]].find(([,steps])=>steps.test(path))?.[0]??'login';
// null answers 404, as a server from before this setting does; a number fails with that status.
let passwordResetEnabled=null;
let holdLogout=null, unloadQuestions=0;
// What /health answers: status and body. null keeps the page of the web app, which is no answer.
let health=null;const monitorReads=[];
// Outages of single endpoints, and the second factors of the account.
let factorsStale=false,holdSession=null,sessionDown=false,logoutDown=false,totpEnabled=true,recoveryCodesLeft=8;
const server=http.createServer(async(req,res)=>{
 try {
 const url=new URL(req.url,'http://localhost');
 const p=url.pathname;
 const chunks=[]; for await(const chunk of req)chunks.push(chunk);
 const rawBody=Buffer.concat(chunks);
 const contentType=String(req.headers['content-type']??'');
 let input=(rawBody.length && !contentType.startsWith('image/'))?JSON.parse(rawBody.toString('utf8')):null;
 const send=(status,value)=>{res.writeHead(status,{'Content-Type':typeof value==='string'?'text/plain':'application/json'});res.end(value===undefined?'':typeof value==='string'?value:JSON.stringify(value));};
 const reqOrigin=`http://${req.headers.host??'127.0.0.1'}`;
 const watched=await monitorReply(p,req.headers['sec-fetch-dest']==='empty',req.headers.cookie);
 if(watched){monitorReads.push(p);Object.entries(watched[2]??{}).forEach(([name,value])=>res.setHeader(name,value));return send(watched[0],watched[1]);}
 if(p==='/health'&&health&&req.headers['sec-fetch-dest']==='empty')return send(...health);
 if(p.startsWith('/v1/')) {
  requests.push({method:req.method,path:p,input});
  const admission=req.headers['x-permesi-zero-token'];
  if(admission){admittedFor.add(purposeOf(p));if(admission!==`fixture-admission-${purposeOf(p)}`)fixtureFailures.push(`${p} came with ${admission}`);}
  if(mutationForbidden && req.method!=='GET')return send(404,'');
  const limited=requestLimitsReply(p,req.method,input);if(limited)return send(...limited);
  const flow=flowReply(p,req.method,admission,rawBody);if(flow)return send(...flow);
  const passkey=passkeyReply(p,input,()=>{sessionKind='full';});if(passkey)return send(...passkey);
  const registration=await registrationReply(req.method,p,input);if(registration)return send(...registration);
  const added=serverReply(req.method,p,input);if(added){Object.entries(added[2]??{}).forEach(([name,value])=>res.setHeader(name,value));return send(added[0],added[1]);}
  const provider=providerReply(req.method,p,input);if(provider)return send(...provider);
  const demand=demandReply(req.method,p,input);if(demand)return send(...demand);
  if(p==='/v1/auth/mfa/totp/verify'&&req.method==='POST'){if(lockTotpCodes){res.setHeader('Retry-After','86400');return send(429,'Rate limited');}if(exhaustMfaChallenge)return send(429,{error:{code:'mfa_challenge_exhausted',message:'MFA challenge exhausted. Sign in again.'}});assert.equal(input.code,'123456');sessionKind='full';return send(200,null);}
  if(p==='/v1/auth/mfa/recovery'&&req.method==='POST'){assert.equal(input.code,'TEST-RECOVERY');sessionKind='mfa_bootstrap';return send(200,null);}
  if(factorsStale&&['/v1/auth/mfa/totp/enroll/start','/v1/auth/mfa/webauthn/register/start','/v1/me/webauthn/register/options'].includes(p))return send(401,{error:{code:'reauthentication_required',message:'Verify your password before this change.'}});
  if(p==='/v1/auth/mfa/totp/enroll/start'){return send(200,{secret:'JBSWY3DPEHPK3PXP',qr_code_url:'data:image/svg+xml,%3Csvg xmlns=%22http://www.w3.org/2000/svg%22/%3E',credential_id:'test-enrollment'});}
  if(p==='/v1/auth/mfa/totp/enroll/finish'){assert.equal(input.code,'123456');sessionKind='full';return send(200,{codes:['TEST-RECOVERY-CODE']});}
  if(p==='/v1/auth/logout'&&req.method==='POST'){await holdLogout;if(logoutDown)return send(503,'');sessionKind='none';return send(204);}
  if(p==='/v1/auth/settings'){assert.equal(req.headers.cookie,undefined);if(passwordResetEnabled===null)return send(404,'');return typeof passwordResetEnabled==='number'?send(passwordResetEnabled,''):send(200,{password_reset_enabled:passwordResetEnabled,email_registration_enabled:emailRegistrationSetting()});}
  if(p==='/v1/auth/session')await holdSession;
  if(p==='/v1/auth/session'&&sessionDown)return send(503,'');
  if(p==='/v1/auth/session')return sessionKind==='none'||(sessionKind==='mfa_challenge'&&exhaustMfaChallenge)?send(401,''):send(200,{user_id:sessionUser?.id??profileId,email:sessionUser?.email??'ui@example.test',is_operator:sessionIsOperator,session_kind:sessionKind,totp_enabled:true,webauthn_enabled:lockTotpCodes,account:sessionAccount});
  if(p==='/v1/me'&&req.method==='GET')return send(200,{id:profileId,email:'ui@example.test',display_name:profileDisplayName,locale:profileLocale,created_at:time,updated_at:time,roles:[],scopes:[],mfa_enabled:true,totp_enabled:totpEnabled,recovery_codes_left:recoveryCodesLeft});
  if(p==='/v1/me'&&req.method==='DELETE'){
   const refusal=accountDeletion.shift();
   if(refusal)return send(refusal==='last_operator'?409:401,{error:{code:refusal,message:'Raw server message'}});
   sessionKind='none';return send(204);
  }
  if(p==='/v1/me'&&req.method==='PATCH'){
   if(input.locale!==undefined&&input.locale.trim()!==''&&!/^[A-Za-z0-9-]+$/.test(input.locale.trim()))return send(400,'Locale must be a valid BCP 47 language tag (letters, digits, and hyphens, up to 32 characters).');
   if(input.display_name!==undefined)profileDisplayName=input.display_name.trim()===''?null:input.display_name.trim();
   if(input.locale!==undefined)profileLocale=input.locale.trim()===''?null:input.locale.trim();
   return send(200,{id:profileId,email:'ui@example.test',display_name:profileDisplayName,locale:profileLocale,created_at:time,updated_at:time,roles:[],scopes:[],mfa_enabled:true,totp_enabled:totpEnabled,recovery_codes_left:recoveryCodesLeft});
  }
  if(p==='/v1/me/activity')return send(200,{items:[{id:profileId,kind:'login',outcome:'failed',method:'password',attempts:3,created_at:time,last_at:time,ip_address:'203.0.113.9'}],next_cursor:null});
  if(p==='/v1/me/sessions'&&req.method==='GET')return send(200,{items:activeSessions,next_cursor:null});
  if(p==='/v1/me/sessions'&&req.method==='DELETE'){sessionKind='none';return send(204);}
  if(p.startsWith('/v1/me/sessions/')&&req.method==='DELETE'){
   const sid=p.slice('/v1/me/sessions/'.length);
   if(return404NextSessionRevoke){return404NextSessionRevoke=false;activeSessions=activeSessions.filter(s=>s.id!==sid);return send(404,'');}
   const before=activeSessions.length;activeSessions=activeSessions.filter(s=>s.id!==sid);
   return activeSessions.length<before?send(204):send(404,'');
  }
  if(p==='/v1/auth/admin/status')return send(200,{bootstrap_open:bootstrapOpen,operator:sessionIsOperator,usable_passkeys:0,cooldown_seconds:0});
  if(p==='/v1/auth/admin/infra'&&req.method==='GET'){infraAuthorization.push(req.headers.authorization??null);const monitored=monitorInfra(),status=monitored?.status??infraStatus;return status===200?send(200,{...monitored?.extra,database:{status:'ok',pool_size:5,active_connections:1,idle_connections:4,permesi_size_bytes:1024},openbao:{status:'ok',version:'fixture',sealed:false},platform:{operator_count:1,recent_attempts_count:null}}):send(status,'');}
  if(p==='/v1/auth/admin/human-check'){
   if(humanCheckStatus!==200)return send(humanCheckStatus);
   if(req.method==='PUT'){humanCheckChanges.push(input);humanCheck={...humanCheck,mode:input.mode};}
   return send(200,humanCheck);
  }
  if(p==='/v1/auth/admin/user-images'){
   if(userImagesStatus!==200)return send(userImagesStatus);
   if(req.method==='PUT'){userImageChanges.push(input);userImagesOn=input.enabled;}
   return send(200,{enabled:userImagesOn});
  }
  if(p==='/v1/auth/admin/network-limits'){
   if(networkLimitsStatus!==200)return send(networkLimitsStatus);
   if(req.method==='POST'){
    networkChanges.push(input);
    if(input.target==='10.0.0.0/8')return send(422);
    if(input.change==='ban'&&input.target==='AS64511')return send(409);
    if(input.change==='ban')networkLimits.banned=[{target:input.target,reason:input.reason,created_by:'ui@example.test',created_at:time,expires_at:time}];
    if(input.change==='lift_ban')networkLimits.banned=[];
    if(input.change==='raise'){networkLimits.requests=[];networkLimits.blocked[0].blocked=false;networkLimits.raised=[{target:input.target,factor:input.factor,reason:input.reason,created_by:'ui@example.test',created_at:time,expires_at:time}];}
    if(input.change==='remove')networkLimits.raised=[];
    if(input.change==='unblock')networkLimits.blocked[1].blocked=false;
   }
   return send(200,networkLimits);
  }
  if(p===`/v1/users/${publicId}`)return send(200,{id:publicId,email:'older@example.test',display_name:null,locale:'en-US',role:null,created_at:time,updated_at:time,last_login_at:null,login_tracking_complete:true,came_with:'Google',company:'company.example'});
  if(p===`/v1/users/${publicId}/applications`)return send(200,{items:[{application_id:app,name:'<b>Shop</b>',connected_at:time}],next_cursor:null});
  if(p===`/v1/users/${profileId}/applications`)return send(403,'');
  if(p===`/v1/users/${publicId}/role`)return factorsStale?send(401,{error:{code:'reauthentication_required',message:'Verify your password before this change.'}}):send(204);
  if(p===`/v1/users/${publicId}/operator`)return send(200,{designation:'disabled',pending_enable:false,requested_by_me:false,requested_by_email:null,requested_reason:null,requested_at:null,can_approve:false});
  if(p===`/v1/auth/admin/users/${profileId}/username`)return req.method==='GET'?send(200,{username:'own-name',profile_version:1,last_withdrawal:null}):send(409);
  if(p===`/v1/auth/admin/users/${publicId}/username`){
   if(pictureStatus!==200)return send(pictureStatus);
   if(req.method==='POST'){
    usernameChanges.push(input);
    if(input.username!==usernameState.username||input.profile_version!==usernameState.profile_version)return send(409);
    usernameState={username:null,profile_version:4,last_withdrawal:{username:input.username,withdrawn_at:time,reason:input.reason,held_until:time,held_for:input.held_for}};
   }
   return send(200,usernameState);
  }
  if(p===`/v1/auth/admin/users/${profileId}/avatar`)return req.method==='GET'?send(200,picture):send(409);
  if(p===`/v1/auth/admin/users/${publicId}/avatar`){
   if(pictureStatus!==200)return send(pictureStatus);
   if(req.method==='POST'){
    pictureChanges.push(input);
    if(input.action==='remove'){if(input.avatar_version!==picture.avatar_version)return send(409);picture={...picture,avatar_version:null,public_url:null,uploads_blocked:true,upload_block_id:40,blocked_images:input.block_image?[{id:41,blocked_at:time,reason:input.reason}]:[],last_removed_at:time,last_reason:input.reason};}
    if(input.action==='allow_uploads'){if(input.block_id!==picture.upload_block_id)return send(409);picture={...picture,uploads_blocked:false,upload_block_id:null};}
    if(input.action==='unblock_image'){if(input.block_id!==41)return send(409);picture={...picture,blocked_images:[]};}
   }
   return send(200,picture);
  }
  if(p==='/v1/auth/admin/elevate'&&req.method==='POST'){assert(sessionIsOperator);return send(200,{expires_at:new Date(Date.now()+600000).toISOString()});}
  if(p==='/v1/admin/providers'&&req.method==='GET')return send(200,knownProviders());
  if(p==='/v1/users/search')return send(...findUsers(req.method,input));
  if(p===`/v1/users/${profileId}`)return send(200,{id:profileId,email:'profile@example.test',display_name:null,locale:'en-US',role:null,created_at:time,updated_at:time,last_login_at:lastLogin,login_tracking_complete:loginTrackingComplete});
  if(p===`/v1/users/${profileId}/operator`)return send(200,{designation:'disabled',pending_enable:false,requested_by_me:false,requested_by_email:null,requested_reason:null,requested_at:null,can_approve:false});
  if(p==='/v1/me/mfa/security-keys')return send(200,[{credential_id:'fixture-security-key',label:'Fixture hardware key',created_at:time,last_used_at:null}]);
  if(p==='/v1/me/webauthn/credentials')return send(200,{preview_mode:false,credentials:[{id:'fixture-passkey',label:'Fixture passkey',created_at:time,last_used_at:null}]});
  if(p==='/v1/me/webauthn/register/options'||p==='/v1/auth/opaque/reauth/start')return send(401,'Fixture password proof rejected.');
  if(p==='/v1/me/oauth/grants'&&req.method==='GET')return send(200,{grants:savedGrants,next_cursor:null});
  if(p===`/v1/me/oauth/grants/${grantId}`&&req.method==='DELETE'){savedGrants=[];return send(204);}
  const profileAnswer=()=>({...publicProfile,user_images:userImagesOn?'on':'off',avatar_uploads:avatarUploads,avatar_removed_at:avatarRemovedAt,username_withdrawn:usernameWithdrawn,username_withdrawn_at:usernameWithdrawn&&time,display_name:profileDisplayName,urls:buildPublicUrls(reqOrigin)});
  if(p==='/v1/me/public-profile'&&req.method==='GET'){
   if(failNextPublicProfileGet){failNextPublicProfileGet=false;return send(500,{error:{code:'internal_error',message:'Internal server error.'}});}
   return send(200,profileAnswer());
  }
  if(p==='/v1/me/public-profile'&&req.method==='PUT'){
   if(input.expected_version!==undefined&&input.expected_version!==publicProfile.profile_version){
    return send(409,'Your public profile changed in another tab or session. Reload before saving.');
   }
   const nextHandle=input.username?input.username.trim().toLowerCase():null;
   if(nextHandle==='admin')return send(400,'That username is reserved.');
   publicProfile={
    ...publicProfile,
    state:'initialized',
    public_id:publicId,
    username:nextHandle,
    profile_public:Boolean(input.profile_public),
    avatar_public:Boolean(input.avatar_public),
    headline:input.headline??null,
    bio:input.bio??null,
    location:input.location??null,
    website_url:input.website_url??null,
    links:Array.isArray(input.links)?input.links:[],
    visibility:input.visibility??publicProfile.visibility,
    profile_version:publicProfile.profile_version===0?1:publicProfile.profile_version+1,
    updated_at:time,
   };
   return send(200,profileAnswer());
  }
  if(p==='/v1/me/public-profile/username-available'&&req.method==='GET'){
   const raw=(url.searchParams.get('username')??'').trim().toLowerCase();
   if(raw==='admin')return send(200,{normalized:null,available:false,reason:'That username is reserved.'});
   if(!/^[a-z0-9][a-z0-9-]{3,30}[a-z0-9]$/.test(raw))return send(200,{normalized:null,available:false,reason:'Username must be 5 to 32 lowercase letters, digits, or hyphens.'});
   return send(200,{normalized:raw,available:true,reason:null});
  }
  if(p.startsWith('/v1/me/public-keys')){
   const file=(kind,suffix)=>({visibility:keyVisibility[kind],url:`${reqOrigin}/${publicId}${suffix}`,username_url:publicProfile.username?`${reqOrigin}/${publicProfile.username}${suffix}`:null});
   const list=()=>({profile_public:publicProfile.profile_public,ssh:publicProfile.public_id?file('ssh','.keys'):null,gpg:publicProfile.public_id?file('gpg','.gpg'):null,keys:publicKeys});
   const stale={error:{code:'reauthentication_required',message:'Verify your password again to change your public keys.'}};
   if(req.method==='GET')return send(200,list());
   if(req.method==='DELETE'){publicKeys=publicKeys.filter(key=>!p.endsWith(key.id));return send(204);}
   if(requireRecentKeyAuthentication)return send(401,stale);
   if(req.method==='POST'&&publicProfile.state!=='initialized')return send(409,{error:{code:'conflict',message:'Save your public profile first.'}});
   if(req.method==='POST'){const gpg=input.key.startsWith('-----BEGIN PGP');publicKeys=[...publicKeys,{id:`99999999-9999-4999-8999-99999999999${publicKeys.length}`,kind:gpg?'gpg':'ssh',algorithm:gpg?'Ed25519':'ssh-ed25519',fingerprint:gpg?'DCE7F162EE83C9175F2199162FF556C0F53450D6':'SHA256:uNiVztksCsDhcc0u9e8BrrJXVGDnOzkLZOTiX9CRqbM',identities:gpg?['Alice Example <alice@example.com>']:[],created_at:time}];return send(201,list());}
   keyVisibility={ssh:input.ssh,gpg:input.gpg};return send(200,list());
  }
  if(p==='/v1/me/avatar'&&req.method==='GET'){
   if(!publicProfile.has_avatar)return send(404,'');
   res.writeHead(200,{'Content-Type':'image/svg+xml; charset=utf-8','Cache-Control':'no-store'});
   return res.end(fallbackAvatarSvg);
  }
  if(p==='/v1/me/avatar'&&req.method==='PUT'){
   publicProfile.state='initialized';
   publicProfile.public_id=publicId;
   publicProfile.has_avatar=true;
   publicProfile.avatar_version='c6ef7f66-d950-40ff-ae40-2fd152cc2e0d';
   publicProfile.profile_version=publicProfile.profile_version===0?2:publicProfile.profile_version+1;
   return send(200,{public_id:publicId,avatar_version:publicProfile.avatar_version,sha256_etag:'0'.repeat(64),stable_avatar_url:`${reqOrigin}/a/${publicId}?s=256`,avatar_public:publicProfile.avatar_public,profile_version:publicProfile.profile_version});
  }
  if(p==='/v1/me/avatar'&&req.method==='DELETE'){
   publicProfile.has_avatar=false;
   publicProfile.avatar_version=null;
   publicProfile.avatar_public=false;
   publicProfile.profile_version+=1;
   return send(204);
  }
  const page=items=>({items,next_cursor:null});
  const stale={error:{code:'reauthentication_required',message:'Recent authentication required.'}};
  if(p==='/v1/applications'||p.startsWith('/v1/applications/'))if(!sessionIsOperator)return send(404,'');
  if(p==='/v1/applications'&&req.method==='GET') {
   if(!manyApplications)return send(200,page(application?[application]:[]));
   const after=url.searchParams.get('after');
   if(after)return after==='app-49'?send(200,page([application])):send(400,'Invalid cursor.');
   return send(200,{items:Array.from({length:50},(_,index)=>({...application,id:`app-${index}`,name:`Application ${index}`})),next_cursor:'app-49'});
  }
  if(p==='/v1/applications') {
   assert.equal(req.method,'POST');
   assert.deepEqual(Object.keys(input).sort(),['access','client','name']);
   assert.deepEqual(Object.keys(input.client).sort(),['client_type','redirect_uris','scopes']);
   if(requireRecentApplicationAuthentication)return send(401,stale);
   if(loseCreation)return req.socket.destroy();
   if(refuseCreation)return send(400,'Redirect URI contains invalid characters or is too long.');
   application=newApplication(input.name,input.access);
   const client={id:'internal-row-id',application_id:app,client_id:clientId,name:input.name,client_type:input.client.client_type,created_at:time,updated_at:time,disabled_at:null};
   clients=[client];
   const credential={id:'99999999-9999-4999-8999-000000000000',created_at:time,expires_at:null};
   return send(201,{application,client,credential:input.client.client_type==='confidential'?{credential,client_secret:`pcs.${credential.id}.${'B'.repeat(43)}`,previous:null}:null});
  }
  if(p.startsWith(base)&&!application)return send(404,'');
  const machine=await machineReply(req.method,url,input,base);if(machine==='broken')return req.socket.destroy();if(machine)return send(...machine);
  if(p===base) {
   if(req.method==='GET')return send(200,application);
   if(req.method==='DELETE') {
    assert.equal(input,null,'Deletion takes no options');
    if(denyNextDelete){denyNextDelete=false;await new Promise(resolve=>setTimeout(resolve,1000));return send(503,{error:{code:'unavailable',message:'Service unavailable. Please try again.'}});}
    if(requireRecentApplicationAuthentication)return send(401,stale);
    application=null;clients=[];people=[];return send(204);
   }
   assert.equal(req.method,'PATCH');assert.equal(Object.keys(input).length,1,'One change at a time');
   if((input.access!==undefined||input.disabled===false)&&requireRecentApplicationAuthentication)return send(401,stale);
   if(input.name!==undefined)application={...application,name:input.name};
   if(input.access!==undefined)application={...application,access:input.access};
   if(input.disabled!==undefined)application={...application,disabled_at:input.disabled?time:null};
   return send(200,application);
  }
  if(p===`${base}/users`) {
   if(req.method==='GET')return send(200,page(people));
   assert.deepEqual(Object.keys(input).sort(),['email','status']);
   if(requireRecentApplicationAuthentication)return send(401,stale);
   if(input.email==='nobody@example.test')return send(404,'');
   const person={user_id:personId,email:input.email,status:input.status,created_at:time};people=[person];return send(200,person);
  }
  if(p===`${base}/connections`)return send(200,page(people.some(x=>x.status==='blocked')?[]:[{user_id:publicId,email:'older@example.test',connected_at:time}]));
  if(p===`${base}/users/${personId}`) {
   if(requireRecentApplicationAuthentication)return send(401,stale);
   if(req.method==='DELETE'){people=[];return send(204);}
   assert.equal(req.method,'PUT');people=[{...people[0],status:input.status}];return send(200,people[0]);
  }
  if(p===`${base}/clients`) {
   if(req.method==='GET')return send(200,page(clients));
   assert.deepEqual(Object.keys(input).sort(),['client_type','name']);
   const value={id:'internal-row-id',application_id:app,client_id:clientId,name:input.name,client_type:input.client_type,created_at:time,updated_at:time,disabled_at:null};clients=[value];return send(201,value);
  }
  if(p===`${base}/clients/${clientId}`) {
   if(req.method==='PATCH'&&input.disabled===false&&requireRecentApplicationAuthentication)return send(401,stale);
   if(denyNextLifecycle && req.method==='PATCH' && input.disabled!==undefined){denyNextLifecycle=false;await new Promise(resolve=>setTimeout(resolve,1500));return send(404,'');}
   if(req.method==='GET')return send(200,clients[0]);
   if(req.method==='DELETE'){clients=[];return send(204);}
   if(input.backchannel_logout_uri!==undefined){if(requireRecentApplicationAuthentication)return send(401,stale);clients[0].backchannel_logout_uri=input.backchannel_logout_uri||null;}
   if(input.name)clients[0].name=input.name;
   if('disabled' in input)clients[0].disabled_at=input.disabled?time:null;
   return send(200,clients[0]);
  }
  const secretBase=`${base}/clients/${clientId}/secrets`;
  if(p===secretBase || p===`${secretBase}/rotate`) {
   if(req.method==='GET')return send(200,secrets);
   assert.equal(req.method,'POST');assert.equal(clients[0].client_type,'confidential');
   if(requireRecentClientAuthentication)return send(401,{error:{code:'reauthentication_required',message:'Recent authentication required.'}});
   const current=secrets.find(value=>!value.expires_at);
   if(p.endsWith('/rotate')) {
    assert.deepEqual(Object.keys(input),['current_secret_id']);
    if(!current || input.current_secret_id!==current.id || secrets.some(value=>value.expires_at))return send(409,'');
    current.expires_at=new Date(Date.now()+900000).toISOString();
   } else {assert.deepEqual(input,{});if(current)return send(409,'');}
   const credential={id:`99999999-9999-4999-8999-${String(++secretSequence).padStart(12,'0')}`,created_at:time,expires_at:null};
   secrets.push(credential);
   if(delaySecretIssue){delaySecretIssue=false;await new Promise(resolve=>setTimeout(resolve,1500));}
   if(loseNextSecretResponse){loseNextSecretResponse=false;return send(503,'');}
   return send(201,{credential,client_secret:`pcs.${credential.id}.${'A'.repeat(43)}`,previous:p.endsWith('/rotate')?current:null});
  }
  if(p.startsWith(secretBase+'/')&&req.method==='DELETE') {
   const id=p.slice(secretBase.length+1);assert(secrets.some(value=>value.id===id));
   secrets=secrets.filter(value=>value.id!==id);return send(204);
  }
  if(p===`${base}/clients/${clientId}/redirect-uris`) {
   if(req.method==='GET')return send(200,redirects);
   if(requireRecentClientAuthentication)return send(401,{error:{code:'reauthentication_required',message:'Recent authentication required.'}});
   if(input.redirect_uris.some(value=>value.includes('#')))return send(400,'Redirect URI contains invalid characters or is too long.');
   redirects=input.redirect_uris;return send(200,redirects);
  }
  if(p===`${base}/clients/${clientId}/scopes`) {if(req.method==='GET')return send(200,allowed);return send(...replaceScopes(input,allowedStore));}
  if(p===`${base}/scopes`) {
   if(req.method==='GET')return send(200,registry);
   assert.deepEqual(Object.keys(input).sort(),['description','name']);
   if(['openid','profile','email','address','phone','offline_access'].includes(input.name))return send(400,'Scope name is reserved.');
   const value={id:'scope-api',application_id:app,name:input.name,description:input.description,kind:'application',created_at:time,updated_at:time};registry.push(value);return send(201,value);
  }
  if(p===`${base}/scopes/scope-api`) {
   if(req.method==='PATCH'){registry.find(value=>value.id==='scope-api').description=input.description;return send(200,registry.find(value=>value.id==='scope-api'));}
   registry=registry.filter(value=>value.id!=='scope-api');allowed=allowed.filter(value=>value!=='jobs:read');return send(204);
  }
  return send(404,'');
 }
 if(p==='/authorize/resume') {
  requests.push({method:req.method,path:p,request_id:url.searchParams.get('request_id')});
  res.writeHead(200,{'Content-Type':'text/html'});return res.end('<!doctype html><title>Resume fixture</title><p>Authorization resume reached</p>');
 }
 if(p==='/config.js'&&!hasConfig){res.writeHead(200,{'Content-Type':'application/javascript'});return res.end('window.PERMESI_CONFIG={api_base_url:location.origin,client_id:" "};');}
 if(p==='/config.js'){res.writeHead(200,{'Content-Type':'application/javascript'});return res.end(`window.PERMESI_CONFIG={api_base_url:location.origin,token_base_url:location.origin,client_id:'00000000-0000-0000-0000-000000000000',opaque_server_id:'auth.permesi.dev'};`);}
 if(p==='/token'){requests.push({method:req.method,path:p});return send(200,{token:`fixture-admission-${url.searchParams.get('purpose')}`});}
 if(/^\/[^/]+\/profile\.json$/.test(p)){
  const handle=decodeURIComponent(p.slice(1,p.length-'/profile.json'.length)).toLowerCase();
  return (publicProfile.profile_public&&(handle===publicId||publicProfile.username===handle))?send(200,buildPublicDto(reqOrigin)):send(404,'');
 }
 if(/^\/a\/[^/]+(\/avatar)?$/.test(p)){
  res.writeHead(200,{'Content-Type':'image/svg+xml; charset=utf-8','Cache-Control':'public, max-age=300, stale-while-revalidate=60'});
  return res.end(fallbackAvatarSvg);
 }
 const target=path.join(root,p==='/'?'index.html':p);
 const file=fs.existsSync(target)&&fs.statSync(target).isFile()?target:path.join(root,'index.html');
 res.writeHead(200,{'Content-Type':file.endsWith('.wasm')?'application/wasm':file.endsWith('.js')?'application/javascript':file.endsWith('.css')?'text/css':file.endsWith('.svg')?'image/svg+xml':'text/html'});
 fs.createReadStream(file).pipe(res);
 } catch(error) {
  fixtureFailures.push(error.message);
  if(!res.headersSent)res.writeHead(500, {'Content-Type':'text/plain'});
  res.end('Fixture rejected an unexpected request');
 }
});
await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
const origin=`http://127.0.0.1:${server.address().port}`;
const workspace=createBrowserWorkspace('permesi-oauth-ui-');
const profile=workspace.profile;
// Give headless Chromium a desktop pointer so hover media queries match.
const desktopPointer='--blink-settings=primaryPointerType=4,availablePointerTypes=4,primaryHoverType=2,availableHoverTypes=2';
const browser=spawn('chromium',['--headless',desktopPointer,'--no-sandbox','--disable-dev-shm-usage','--disable-background-networking','--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost, EXCLUDE ::1, EXCLUDE [::1]','--remote-debugging-port=0',`--user-data-dir=${profile}`,'about:blank'],{stdio:'ignore'});
let socket;
const delay=ms=>new Promise(resolve=>setTimeout(resolve,ms));
try {
 for(let i=0;i<100&&!devToolsReady(profile);i++)await delay(100);
 const targets=await(await fetch(devToolsListUrl(profile))).json();
 socket=new WebSocket(targets.find(value=>value.type==='page').webSocketDebuggerUrl);
 await new Promise((resolve,reject)=>{socket.onopen=resolve;socket.onerror=reject;});
 let sequence=0;const pending=new Map();const exceptions=[];
 socket.onmessage=event=>{const value=JSON.parse(event.data);if(value.id){const callback=pending.get(value.id);pending.delete(value.id);value.error?callback.reject(value.error):callback.resolve(value.result);}if(value.method==='Runtime.exceptionThrown')exceptions.push(value.params);
  // An open dialog blocks the page, so one no step expects is answered and fails the run.
  if(value.method==='Page.javascriptDialogOpening'&&value.params.type==='confirm'){exceptions.push(value.params);call('Page.handleJavaScriptDialog',{accept:true}).catch(()=>{});}
  if(value.method==='Page.javascriptDialogOpening'&&value.params.type==='beforeunload'){unloadQuestions+=1;call('Page.handleJavaScriptDialog',{accept:true}).catch(()=>{});}};
 const call=(method,params={})=>new Promise((resolve,reject)=>{const id=++sequence;pending.set(id,{resolve,reject});socket.send(JSON.stringify({id,method,params}));});
 const evaluate=async(expression)=>{const result=await call('Runtime.evaluate',{expression,returnByValue:true,awaitPromise:true,userGesture:true});if(result.exceptionDetails)throw Error(JSON.stringify(result.exceptionDetails));return result.result.value;};
 // Runs a page function with serialized arguments, so values never become part of generated code.
 const evaluateWith=async(fn,...args)=>{const scope=await call('Runtime.evaluate',{expression:'globalThis'});const result=await call('Runtime.callFunctionOn',{objectId:scope.result.objectId,functionDeclaration:String(fn),arguments:args.map(value=>({value})),returnByValue:true,awaitPromise:true,userGesture:true});if(result.exceptionDetails)throw Error(JSON.stringify(result.exceptionDetails));return result.result.value;};
 async function poll(expression, description) {
   for (let i = 0; i < 100; i++) {
     // A document that is being replaced cannot answer; ask its successor.
     const holds = await evaluate(expression).catch(error => {
       if (/navigated or closed|context was destroyed|Cannot find context/.test(error.message)) return false;
       throw error;
     });
     if (holds) return;
     await delay(150);
   }
   throw Error(`Timeout: ${description}\n${await evaluate('document.body.innerText')}`);
 }
 const wait = expression => poll(`(()=>{try{return Boolean(${expression});}catch{return false;}})()`, expression);
 const control=text=>`(()=>{const scope=document.querySelector('dialog[open]')||document;return [...scope.querySelectorAll('a,button,summary')].find(e=>{const label=e.cloneNode(true);label.querySelectorAll('[aria-hidden=true]').forEach(node=>node.remove());return e.getClientRects().length&&!e.disabled&&(e.getAttribute('aria-label')===${JSON.stringify(text)}||label.textContent.trim()===${JSON.stringify(text)});});})()`;
 const click = text => poll(`(() => {
   const element = ${control(text)};
   if (!element) return false;
   element.click();
   return true;
 })()`, `enabled control ${text}`);
 // People without the side navigation open a section from the account home.
 const openSection=async href=>{if(await evaluate("location.pathname!=='/account'")){await click('Account');await wait("location.pathname==='/account'");}const entry=`document.querySelector('section[aria-label="Account sections"] a[href="${href}"]')`;await wait(entry);await evaluate(`${entry}.click()`);await wait(`location.pathname===${JSON.stringify(href)}`);};
 const fill=async(id,value)=>{await wait(`document.getElementById(${JSON.stringify(id)}) && !document.getElementById(${JSON.stringify(id)}).disabled`);return evaluate(`(()=>{const e=document.getElementById(${JSON.stringify(id)});if(!e)throw Error('Missing input');const proto=e.tagName==='TEXTAREA'?HTMLTextAreaElement.prototype:HTMLInputElement.prototype;Object.getOwnPropertyDescriptor(proto,'value').set.call(e,${JSON.stringify(value)});e.dispatchEvent(new Event('input',{bubbles:true}));})()`);};
 // Leaves for another site and comes back. The browser must show the kept page, or this proves nothing.
 const leaveAndReturn=async()=>{
  await evaluate('window.keptPage=true');
  await call('Page.navigate',{url:origin.replace('127.0.0.1','localhost')+'/favicon.ico'});await wait("location.hostname==='localhost'");
  await evaluate('history.back()');await wait("location.hostname==='127.0.0.1'");
  assert(await evaluate('window.keptPage===true'),'The browser did not keep the page');
 };
 const goto=async(p)=>{await call('Page.navigate',{url:origin+p});};
 await call('Runtime.enable');await call('Page.enable');await call('Page.bringToFront');
 // A control replaced by a render between browser commands must be clicked in the turn that found it.
 await evaluateWith(() => {
   const button = document.createElement('button');
   button.textContent = 'Transient fixture control';
   button.onclick = () => { document.body.dataset.clicked = 'yes'; };
   const rects = button.getClientRects.bind(button);
   button.getClientRects = () => { queueMicrotask(() => button.remove()); return rects(); };
   document.body.append(button);
 });
 await click('Transient fixture control');
 assert.equal(await evaluate('document.body.dataset.clicked'), 'yes');
 const presetMarker=await call('Page.addScriptToEvaluateOnNewDocument',{source:"if(location.protocol!=='chrome-error:')localStorage.setItem('permesi_logged_in','true');"});
 await call('Emulation.setDeviceMetricsOverride',{width:1280,height:950,deviceScaleFactor:1,mobile:false});
 const captureMetadata=async(name)=>{
  for(const width of [1280,390]){
   await call('Emulation.setDeviceMetricsOverride',{width,height:950,deviceScaleFactor:1,mobile:false});await delay(150);
   assert(await evaluate(`document.documentElement.scrollWidth<=${width}`),`${name} metadata must fit ${width}px`);
   assert(await evaluate("[...document.querySelectorAll('.metadata-row')].every(row=>{const label=row.querySelector('dt').getBoundingClientRect(),value=row.querySelector('dd').getBoundingClientRect();return value.left-label.right>=0 && value.left-label.right<=12;})"),`${name} must not contain stretched label/value gaps`);
   assert(await evaluate("[...new Set([...document.querySelectorAll('.metadata-row')].map(row=>row.parentElement))].every(list=>getComputedStyle(list).rowGap==='8px'&&!/(^|\\s)space-y-/.test(list.className))"),`${name} metadata must use the shared 0.5rem row gap without dead spacing utilities`);
   assert(await evaluate("[...document.querySelectorAll('.copy-value code button')].every(button=>{const code=button.closest('code'),walker=document.createTreeWalker(code,NodeFilter.SHOW_TEXT);let node,last;while(node=walker.nextNode())if(node.textContent.trim()&&!button.contains(node))last=node;if(!last)return false;const range=document.createRange();range.setStart(last,last.length-1);range.setEnd(last,last.length);const text=range.getBoundingClientRect(),icon=button.getBoundingClientRect();return Math.abs(icon.left-text.right-6)<=2&&icon.top<=text.bottom&&icon.bottom>=text.top;})"),`${name} copy icon must immediately follow the final characters even when wrapped`);
   const image=await call('Page.captureScreenshot',{format:'png',captureBeyondViewport:true});workspace.writeScreenshot(`permesi-${name}-${width===390?'mobile':'desktop'}.png`,Buffer.from(image.data,'base64'));
  }
  await call('Emulation.setDeviceMetricsOverride',{width:1280,height:950,deviceScaleFactor:1,mobile:false});
 };
 const screenshots=async(name)=>{
  const detailed=/^((monitor|registration|signup|server|machine)-|users)/.test(name);
  const sizes=detailed ? [1280,390,320].flatMap(width=>[[width,'light'],[width,'dark']]) : [[1280,'light'],[390,'light'],[390,'dark']];
  for(const [width,scheme] of sizes) {
   await call('Emulation.setDeviceMetricsOverride',{width,height:950,deviceScaleFactor:1,mobile:false});
   await call('Emulation.setEmulatedMedia',{features:[{name:'prefers-color-scheme',value:scheme}]});await delay(150);
   assert(await evaluate(`document.documentElement.scrollWidth<=${width}`),`${name} must fit ${width}px`);
   if(detailed)assert(await evaluate("[...document.querySelectorAll('main,dialog[open]')].every(e=>e.scrollWidth<=e.clientWidth)"),`${name} must not scroll sideways at ${width}px`);
   const image=await call('Page.captureScreenshot',{format:'png',captureBeyondViewport:true});workspace.writeScreenshot(`permesi-${name}-${width}-${scheme}.png`,Buffer.from(image.data,'base64'));
  }
  await call('Emulation.setEmulatedMedia',{features:[]});await call('Emulation.setDeviceMetricsOverride',{width:1280,height:950,deviceScaleFactor:1,mobile:false});
 };
 await goto('/account/profile');await wait("document.querySelector('button[aria-label=\"Copy user ID\"]') && document.querySelectorAll('time').length===2");await captureMetadata('me-metadata');
 assert(await evaluate("[...document.querySelectorAll('dd span.rounded')].filter(e=>e.textContent==='Not set').length===2"),'Missing profile values use neutral pills');
 assert(await evaluate("['Joined','Last Updated'].every(label=>[...document.querySelectorAll('dt')].some(e=>e.textContent===label))"),'Profile timestamp labels match administrator user metadata');
 await call('Emulation.setDeviceMetricsOverride',{width:390,height:950,deviceScaleFactor:1,mobile:false});
 const profileCopyHeight=await evaluate("document.querySelector('.copy-value').getBoundingClientRect().height");
 await evaluate("Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async()=>{throw Error('Fixture clipboard denied')}}})");
 await click('Copy user ID');await wait("document.querySelector('.copy-value [role=status]').innerText.trim()==='Copy failed. Select the value to copy it.'");
 assert.equal(await evaluate("document.querySelector('.copy-value').getBoundingClientRect().height"),profileCopyHeight,'Failed compact copy must not move metadata');
 await evaluate("navigator.clipboard.writeText=async value=>{window.profileCopiedValue=value}");
 await click('Copy user ID');await wait("document.querySelector('.copy-value [role=status]').innerText.trim()==='Copied.'");
 assert.equal(await evaluate('window.profileCopiedValue'),profileId,'Compact copy retains the full UUID after wrapping');
 assert.equal(await evaluate("document.querySelector('.copy-value').getBoundingClientRect().height"),profileCopyHeight,'Successful compact copy must not move metadata');
 await evaluate("delete navigator.clipboard");
 await call('Emulation.setDeviceMetricsOverride',{width:1280,height:950,deviceScaleFactor:1,mobile:false});
 // Personal Account experience: overview, editable personal info (including clearing & validation), privacy boundaries, mobile nav, and active session sign-out.
 await goto('/account');await wait("document.body.innerText.includes('Welcome to your Permesi Account')");
 assert(await evaluate("document.querySelector('#administration-heading')===null"),'Only operators get the administration list');
 assert(await evaluate("document.querySelector('aside')===null"),'People who are not operators get no side navigation');
 assert.deepEqual(await evaluate("[...document.querySelectorAll('section[aria-label=\"Account sections\"] a')].map(e=>e.getAttribute('href'))"),['/account/profile','/account/security','/account/apps','/account/public','/account/privacy']);
 // Each entry has an icon colour of its own.
 assert.equal(await evaluate("new Set([...document.querySelectorAll('section[aria-label=\"Account sections\"] a > span:first-child')].map(e=>getComputedStyle(e).backgroundColor)).size"),5);
 assert(await evaluate("document.querySelector('#first-operator')===null"),'A server with an operator does not ask for one');
 // A new server leads whoever signs in to the setup of its first operator, and only there.
 {const before=publicProfile;publicProfile={...before,has_avatar:true,avatar_version:'7'};
 await goto('/account');await wait("document.querySelector('a[aria-label=\"Change your photo\"] img')?.naturalWidth>0");publicProfile=before;}
 bootstrapOpen=true;await goto('/account');await wait("document.querySelector('#first-operator')?.innerText.includes('no administrator yet')");
 await screenshots('account-first-operator');
 await click('Set up administration');await wait("location.pathname==='/console/admin/claim'");
 await click('Account');await wait("location.pathname==='/account'");bootstrapOpen=false;
 // Long unbroken display names must wrap cleanly on 390px mobile viewports and mobile menu must mark exactly one current page.
 profileDisplayName='VeryLongUnbrokenPersonalAccountDisplayNameForMobileWrapCheck'.repeat(2);
 await goto('/account');await wait("document.body.innerText.includes('VeryLongUnbrokenPersonalAccountDisplayNameForMobileWrapCheck')");
 await call('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:false});await delay(100);
 assert(await evaluate('document.documentElement.scrollWidth <= 390'),'Account overview with long display name must fit 390px mobile viewport');
 await click('Open main menu');await wait("document.querySelector('#navbar-default').innerText.includes('Sign Out')");
 assert(await evaluate("document.querySelector('#navbar-default a[href=\"/account/security\"]')===null"),'The account home is the only navigation on a phone too');
 await click('Close main menu');
 profileDisplayName=null;
 await call('Emulation.setDeviceMetricsOverride',{width:1280,height:950,deviceScaleFactor:1,mobile:false});
 await openSection('/account/privacy');await wait("document.body.innerText.includes('Private to you') && document.body.innerText.includes('Shared with apps') && document.body.innerText.includes('Public profile') && document.body.innerText.includes('Your public profile and universal avatar are currently off.')");
 assert.deepEqual(await evaluate("[...document.querySelectorAll('article h3')].map(e=>e.textContent.trim())"),['Private to you','Shared with apps','Public profile'],'Privacy tier cards must use semantic h3 headings');
 // Canonical open-door brand mark SVG must be present in the shared header and public logo asset.
 assert(await evaluate("Boolean(document.querySelector('header svg path[d*=\"M13 4.562v16.157\"]'))"),'Header must render the canonical open-door Permesi brand mark');
 assert(fs.readFileSync(path.join(root,'logo.svg'),'utf8').includes('M13 4.562v16.157'),'Static logo.svg must preserve the exact canonical open-door SVG geometry');
 // Public profile & universal avatar management experience:
 // 1) Transient 500 surfaces a user-friendly error with Try again (never raw "Request failed (500)").
 failNextPublicProfileGet=true;
 await goto('/account/public');await wait("document.body.innerText.includes(\"We couldn't load your public profile settings right now\")");
 assert(!await evaluate("document.body.innerText.includes('Request failed (500)') || document.body.innerText.includes('Internal server error')"),'Personal account UI must not expose raw HTTP 500 error copy');
 // 2) The first visit already shows every field, also the keys, and nothing is public.
 await click('Try again');await wait("document.querySelector('#profile-status')?.innerText.includes('Only you can see this')");
 assert.deepEqual(await evaluate("[...document.querySelectorAll('[id^=line-]')].map(e=>e.id)"),['line-photo','line-name','line-username','line-headline','line-about','line-location','line-website','line-links']);
 await wait("document.getElementById('public-keys')?.innerText.includes('No keys yet')");
 assert.equal(await evaluate("document.querySelectorAll('[id^=audience-]').length"),0,'While the page is off nobody else sees anything, so no line says so');
 const saves=()=>requests.filter(value=>value.path==='/v1/me/public-profile'&&value.method==='PUT').map(value=>value.input);
 const openLine=async(id,input)=>{await evaluate(`document.getElementById('edit-${id}').click()`);await wait(`document.activeElement?.id==='${input}'`);};
 const inLine=(id,text)=>evaluate(`[...document.querySelectorAll('#line-${id} button')].find(e=>e.textContent.trim()===${JSON.stringify(text)}).click()`);
 const lineShows=(id,text)=>wait(`document.getElementById('line-${id}').innerText.includes(${JSON.stringify(text)})`);
 // 3) Two lines are open, a photo is uploaded, and one line is saved: the other draft stays.
 await openLine('headline','public-headline');await fill('public-headline','Open-source identity engineer');
 await openLine('about','public-about');await fill('public-about','Private bio that stays hidden');
 await evaluate(`(async()=>{const canvas=document.createElement('canvas');canvas.width=64;canvas.height=64;const ctx=canvas.getContext('2d');ctx.fillStyle='#0f172a';ctx.fillRect(0,0,64,64);const blob=await new Promise(resolve=>canvas.toBlob(resolve,'image/png'));const file=new File([blob],'avatar.png',{type:'image/png'});const dt=new DataTransfer();dt.items.add(file);const input=document.querySelector('input[type=file]');input.files=dt.files;input.dispatchEvent(new Event('change',{bubbles:true}));})()`);
 await click('Save photo');await lineShows('photo','Saved');await wait("document.querySelector('#line-photo img')");
 assert.equal(await evaluate("document.getElementById('public-headline').value"),'Open-source identity engineer','Uploading a photo keeps open drafts');
 await inLine('headline','Save');await lineShows('headline','Saved');
 assert.equal(await evaluate("document.getElementById('public-about').value"),'Private bio that stays hidden','Saving one line keeps the draft of another');
 assert.equal(saves().length,1);assert.equal(saves()[0].headline,'Open-source identity engineer');assert.equal(saves()[0].bio,null,'A draft is not saved with another line');
 assert.equal(saves()[0].expected_version,2,'The save is based on the version after the upload');
 await wait("document.activeElement?.id==='edit-headline'");
 // Leaving asks because of the draft; a saved line alone does not.
 await evaluate("window.leaveQuestions=0;window.confirm=()=>{window.leaveQuestions+=1;return false;}");
 await click('Account');await wait('window.leaveQuestions===1');assert.equal(await evaluate('location.pathname'),'/account/public');
 // 4) The profile changed in another window: nothing is overwritten, and the draft is still there.
 publicProfile={...publicProfile,location:'Lisbon',profile_version:publicProfile.profile_version+1};
 await inLine('about','Save');await lineShows('about','changed somewhere else');await lineShows('location','Lisbon');
 assert.equal(publicProfile.bio,null);assert.equal(await evaluate("document.getElementById('public-about').value"),'Private bio that stays hidden');
 await inLine('about','Save');await lineShows('about','Saved');
 assert.equal(publicProfile.location,'Lisbon','The change from the other window survives');
 // 5) A username is checked while typing, and a refused one stays in its editor.
 await openLine('username','public-username');await fill('public-username','admin');await lineShows('username','That username is reserved.');
 await inLine('username','Save');await wait("document.querySelector('#line-username [role=alert]')?.innerText.includes('reserved')");
 await fill('public-username','alice');await lineShows('username','alice is available.');
 await inLine('username','Save');await lineShows('username','Saved');
 await openLine('website','public-website');await fill('public-website','https://alice.example');await inLine('website','Save');await lineShows('website','Saved');
 // A cancelled line keeps what was saved.
 await openLine('website','public-website');await fill('public-website','https://other.example');await inLine('website','Cancel');await lineShows('website','https://alice.example');
 // 6) A link that was typed but not added is saved too; half of one is explained.
 await evaluate("document.getElementById('edit-links').click()");await fill('new-link-label','GitHub');
 await inLine('links','Save');await lineShows('links','A link needs a name and an address');
 await fill('new-link-url','https://github.com/alice');await inLine('links','Save');await lineShows('links','Saved');
 assert.deepEqual(publicProfile.links,[{label:'GitHub',url:'https://github.com/alice'}]);
 // 7) Turning the page on asks once, names every filled field, and publishes only what is ticked.
 assert.equal(publicProfile.profile_public,false);
 await evaluate("document.getElementById('toggle-profile-public').click()");await wait("document.querySelector('#publish-profile-dialog').open");
 assert.equal(publicProfile.profile_public,false,'Asking publishes nothing');
 const offered=await evaluate("[...document.querySelectorAll('#publish-profile-dialog input')].map(e=>[e.id,e.checked])");
 assert.deepEqual(offered,[['publish-photo',true],['publish-headline',false],['publish-about',false],['publish-location',false],['publish-website',false],['publish-links',false]]);
 await evaluate("for(const id of ['headline','website','links'])document.getElementById('publish-'+id).click()");
 await screenshots('public-profile-publish');
 await click('Turn on');await wait("document.querySelector('#profile-status').innerText.includes('Everyone can see this')&&!document.querySelector('#publish-profile-dialog').open");
 assert.equal(publicProfile.avatar_public,true);
 assert.deepEqual(publicProfile.visibility,{display_name:'public',avatar:'public',headline:'public',bio:'private',location:'private',website:'public',links:'public'});
 assert.equal(await evaluate("document.getElementById('audience-about').innerText.replace(/\\s+/g,' ').trim().endsWith('Only me')"),true);
 // One line is published and hidden again at once.
 await evaluate("document.getElementById('audience-location').click()");await wait("document.getElementById('audience-location').innerText.includes('Everyone')");
 assert.equal(publicProfile.visibility.location,'public');
 await evaluate("document.getElementById('audience-location').click()");await wait("document.getElementById('audience-location').innerText.includes('Only me')");
 // Turning it off hides the photo's address as well. It asks nothing.
 await evaluate("document.getElementById('toggle-profile-public').click()");await wait("document.querySelector('#profile-status').innerText.includes('Only you can see this')");
 assert.deepEqual([publicProfile.profile_public,publicProfile.avatar_public],[false,false]);
 await evaluate("document.getElementById('toggle-avatar-public').click()");await wait("document.querySelector('main').innerText.includes('can still show your photo')");
 assert.deepEqual([publicProfile.profile_public,publicProfile.avatar_public],[false,true],'The photo can be used elsewhere without a page');
 await evaluate("document.getElementById('toggle-profile-public').click()");await wait("document.querySelector('#publish-profile-dialog').open");
 await click('Turn on');await wait("document.querySelector('#profile-status').innerText.includes('Everyone can see this')");
 await click('See how others see it');await wait("document.querySelector('#profile-preview').open&&document.querySelector('#profile-card').innerText.includes('Open-source identity engineer')");
 assert(!await evaluate("/Private bio|Lisbon/.test(document.querySelector('#profile-card').innerText)"),'The preview hides what others do not see');
 assert.deepEqual(await evaluate("[...document.querySelectorAll('#profile-card a')].map(link=>[link.textContent,new URL(link.href).pathname])"),[['JSON',`/${publicId}/profile.json`],['vCard',`/${publicId}/vcard`]],'The preview offers the same documents as the page');
 await click('Close dialog');
 await evaluate("document.querySelector('#profile-addresses').open=true");
 await wait(`document.body.textContent.includes(location.origin+'/alice') && document.body.textContent.includes('/a/${publicId}')`);
 {
  const shot=await call('Page.captureScreenshot',{format:'png',captureBeyondViewport:true});
  workspace.writeScreenshot('permesi-public-profile-settings-desktop.png',Buffer.from(shot.data,'base64'));
  await call('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:false});await delay(150);
  assert(await evaluate('document.documentElement.scrollWidth <= 390'),'Public profile settings must fit 390px mobile viewport');
  const mshot=await call('Page.captureScreenshot',{format:'png',captureBeyondViewport:true});
  workspace.writeScreenshot('permesi-public-profile-settings-mobile.png',Buffer.from(mshot.data,'base64'));
  await call('Emulation.setDeviceMetricsOverride',{width:1280,height:950,deviceScaleFactor:1,mobile:false});
 }
 // Public keys: private keys never leave the page, publishing is separate per kind, and the
 // permanent address comes first.
 {
  const press=text=>evaluate(`[...document.querySelectorAll('#public-keys button')].find(button=>button.textContent.trim().startsWith('${text}')).click()`);
  const posts=()=>requests.filter(value=>value.path==='/v1/me/public-keys'&&value.method==='POST').length;
  await wait("document.getElementById('public-keys')?.innerText.includes('No keys yet')");
  const paste=value=>evaluate(`(()=>{const area=document.getElementById('new-public-key');area.value=${JSON.stringify(value)};area.dispatchEvent(new Event('input',{bubbles:true}));})()`);
  await paste('-----BEGIN OPENSSH PRIVATE KEY-----\nc2VjcmV0');await press('Add key');
  await wait("document.getElementById('public-keys').innerText.includes('That is a private key')");
  assert.equal(posts(),0,'A private key must not be sent');
  await paste('ssh-ed25519 AAAA alice@laptop');await press('Add key');
  await wait("document.getElementById('public-keys').innerText.includes('SHA256:uNiVztksCsDhcc0u9e8BrrJXVGDnOzkLZOTiX9CRqbM')");
  assert.equal(await evaluate("document.getElementById('new-public-key').value"),'');
  await paste('-----BEGIN PGP PUBLIC KEY BLOCK-----');await press('Add key');
  await wait("document.getElementById('public-keys').innerText.includes('alice@example.com')");
  assert(!await evaluate(`document.getElementById('public-keys').textContent.includes('/${publicId}.keys')`),'Hidden keys have no address to copy');
  await evaluate("document.getElementById('publish-ssh-keys').click()");
  await wait(`document.getElementById('public-keys').textContent.includes(location.origin+'/${publicId}.keys')`);
  assert.deepEqual(keyVisibility,{ssh:'public',gpg:'private'});
  // An old sign-in asks for the password and leaves the switch where the server has it.
  requireRecentKeyAuthentication=true;await evaluate("document.getElementById('publish-gpg-keys').click()");
  await wait("document.querySelector('dialog[open]')?.innerText.includes('Verify your password')");
  assert(!await evaluate("document.getElementById('publish-gpg-keys').checked"),'A refused switch must not look on');
  requireRecentKeyAuthentication=false;await evaluate("[...document.querySelectorAll('dialog[open] button')].find(button=>button.textContent.trim()==='Cancel').click()");
  await evaluate("document.getElementById('public-keys').scrollIntoView()");
  const shot=await call('Page.captureScreenshot',{format:'png'});
  workspace.writeScreenshot('permesi-public-keys-desktop.png',Buffer.from(shot.data,'base64'));
  await call('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:false});await delay(150);
  assert(await evaluate('document.documentElement.scrollWidth <= 390'),'Public keys must fit 390px mobile viewport');
  await call('Emulation.setDeviceMetricsOverride',{width:1280,height:950,deviceScaleFactor:1,mobile:false});
  await press('Remove');await wait("!document.getElementById('public-keys').innerText.includes('SHA256:uNiVztksCsDhcc0u9e8BrrJXVGDnOzkLZOTiX9CRqbM')");
 }
 // Public identity card renders published fields without exposing private email or unpublished bio.
 await goto('/alice');await wait("document.body.innerText.includes('@alice') && document.body.innerText.includes('Open-source identity engineer') && document.body.innerText.includes('GitHub')");
 assert(!await evaluate("document.querySelector('main').innerText.includes('ui@example.test')"),'Public identity page must never expose private account email');
 assert(!await evaluate("document.querySelector('main').innerText.includes('Private bio that stays hidden')"),'Public identity page must omit attributes marked private');
 assert(await evaluate("Boolean(document.querySelector('main svg path[d*=\"M13 4.562v16.157\"]'))"),'Public identity page must display canonical open-door brand mark inside the card');
 {
  const shot=await call('Page.captureScreenshot',{format:'png',captureBeyondViewport:true});
  workspace.writeScreenshot('permesi-public-profile-card-desktop.png',Buffer.from(shot.data,'base64'));
  await call('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:false});await delay(150);
  assert(await evaluate('document.documentElement.scrollWidth <= 390'),'Public identity card must fit 390px mobile viewport');
  const mshot=await call('Page.captureScreenshot',{format:'png',captureBeyondViewport:true});
  workspace.writeScreenshot('permesi-public-profile-card-mobile.png',Buffer.from(mshot.data,'base64'));
  await call('Emulation.setDeviceMetricsOverride',{width:1280,height:950,deviceScaleFactor:1,mobile:false});
 }
 // The public ID opens the same card, and every address to copy or download uses it.
 assert(await evaluate(`[...document.querySelectorAll('main footer a')].filter(a=>a.href.includes('/${publicId}/')).length===2`),'JSON and vCard links must use the public ID');
 await goto(`/${publicId}`);await wait("document.body.innerText.includes('@alice') && document.body.innerText.includes('Open-source identity engineer')");
 // Without a username the profile stays public under its ID and shows no alias.
 publicProfile={...publicProfile,username:null};
 await goto(`/${publicId}`);await wait("document.body.innerText.includes('Open-source identity engineer')");
 assert(!await evaluate("document.querySelector('main').innerText.includes('@')"),'A profile without a username must not show one');
 await goto('/alice');await wait("document.body.innerText.includes('Public profile not found')");
 await goto('/account/public');await wait(`document.body.textContent.includes(location.origin+'/${publicId}') && document.getElementById('toggle-profile-public')?.ariaChecked==='true'`);
 assert(!await evaluate("document.body.textContent.includes('Username link')"),'The username link must be absent without a username');
 // A first key creates the profile it is stored with, and publishes nothing.
 {
  const before={publicProfile,publicKeys,keyVisibility};publicKeys=[];keyVisibility={ssh:'private',gpg:'private'};
  publicProfile={...publicProfile,state:'uninitialized',public_id:null,username:null,profile_public:false,avatar_public:false,has_avatar:false,headline:null,bio:null,location:null,website_url:null,links:[],urls:null,profile_version:0};
  await goto('/account/public');await wait("document.getElementById('public-keys')?.innerText.includes('No keys yet')");
  assert(!await evaluate("!!document.getElementById('publish-ssh-keys')"),'Nothing can be published before there is a profile');
  const count=saves().length;
  await fill('new-public-key','ssh-ed25519 AAAA alice@laptop');await evaluate("[...document.querySelectorAll('#public-keys button')].find(e=>e.textContent.trim()==='Add key').click()");
  await wait("document.getElementById('public-keys').innerText.includes('SHA256:')&&document.getElementById('publish-ssh-keys')&&!document.getElementById('publish-ssh-keys').checked");
  assert.equal(saves().length,count+1);assert.deepEqual([saves().at(-1).expected_version,saves().at(-1).profile_public,saves().at(-1).avatar_public],[0,false,false]);
  ({publicProfile,publicKeys,keyVisibility}=before);
 }
 publicProfile={...publicProfile,username:'alice'};
 // Nonexistent/private handle renders clean empty state without repeating the brand mark inside the card.
 await goto('/nobody');await wait("document.body.innerText.includes('Public profile not found')");
 assert.equal(await evaluate("document.querySelectorAll('main svg path[d*=\"M13 4.562v16.157\"]').length"),0,'Public profile not-found card must use semantic Lucide icons instead of repeating the brand mark');
 assert(await evaluate("Boolean([...document.querySelectorAll('main a')].find(a=>a.textContent.trim()==='Create account')?.querySelector('svg.lucide'))"),'Public profile not-found Create account CTA must use a semantic Lucide icon');
 for(const unknown of ['/not_a_page','/u/alice',`/p/${publicId}`]){await goto(unknown);await wait("document.body.innerText.includes('Page not found')");}
 await goto('/console');await wait("location.pathname==='/account'");
 // Reset fixture public profile back to uninitialized private state before continuing remaining account tests.
 publicProfile={...publicProfile,state:'uninitialized',public_id:null,username:null,profile_public:false,avatar_public:false,headline:null,bio:null,website_url:null,links:[],profile_version:0};
 await call('Emulation.setDeviceMetricsOverride',{width:1280,height:950,deviceScaleFactor:1,mobile:false});
 await openSection('/account/profile');await wait("document.body.innerText.includes('Basic info')");
 await click('Edit');
 await wait("document.activeElement?.id === 'profile-display-name'");
 // The link back to the account home asks before it discards a draft, like the side navigation.
 await fill('profile-display-name','Draft');await evaluate("window.leaveQuestions=0;window.confirm=()=>{window.leaveQuestions+=1;return false;}");
 await click('Account');await wait('window.leaveQuestions===1');
 assert.deepEqual(await evaluate("[location.pathname,document.querySelector('#profile-display-name').value]"),['/account/profile','Draft']);
 assert(await evaluate("[...document.querySelectorAll('button')].find(e=>e.textContent.trim()==='Refresh').disabled"),'Refresh must be disabled while editing personal info');
 await click('Cancel');
 await wait("document.activeElement?.textContent.trim() === 'Edit'");
 await click('Edit');
 await fill('profile-display-name','Ada Lovelace');await fill('profile-locale','en_US');
 await wait("document.body.innerText.includes('Unsaved changes')");
 await click('Save changes');
 await wait("document.querySelector('[role=alert]')?.innerText.includes('BCP 47 language tag')");
 assert.equal(profileDisplayName,null,'Rejected profile PATCH must leave saved display name unchanged');
 assert.equal(profileLocale,null,'Rejected profile PATCH must leave saved locale unchanged');
 await fill('profile-locale','en-US');
 await click('Save changes');await wait("document.body.innerText.includes('Personal information saved.') && document.body.innerText.includes('Ada Lovelace')");
 // Clearing an existing value via PATCH /v1/me restores Not set cleanly.
 await click('Edit');await fill('profile-display-name','');await fill('profile-locale','');
 await click('Save changes');await wait("document.body.innerText.includes('Personal information saved.') && [...document.querySelectorAll('dd span.rounded')].filter(e=>e.textContent==='Not set').length===2");
 await openSection('/account/security');await wait("document.body.innerText.includes('Active sessions') && document.body.innerText.includes('Current session') && document.body.innerText.includes('Session 3')");
 await wait("document.body.innerText.includes('Recent activity') && document.body.innerText.includes('Refused password') && document.body.innerText.includes('3 in this hour') && document.body.innerText.includes('203.0.113.9')");
 assert(await evaluate("document.querySelector('button[aria-label=\"Sign out session (current)\"]')!==null"),'Current session button must satisfy WCAG Label-in-Name with distinct accessible name');
 await click('Sign out session (current)');
 await wait("document.querySelector('dialog[open]') && document.body.innerText.includes('This is your current browser session.')");
 await click('Cancel');
 await click(`Sign out session 2 started at ${time}`);await wait("document.querySelector('dialog[open]') && document.body.innerText.includes('That browser or device will be signed out')");
 await click('End session');await wait("document.body.innerText.includes('Session signed out.')");
 assert.equal(activeSessions.length,2);
 return404NextSessionRevoke=true;
 await click(`Sign out session 2 started at ${time}`);await wait("document.querySelector('dialog[open]')");
 await click('End session');await wait("document.body.innerText.includes('That session has already ended.')");
 assert.equal(activeSessions.length,1);
 await click('Sign out everywhere');await wait("document.querySelector('#sign-out-everywhere').open");
 await evaluate("[...document.querySelectorAll('#sign-out-everywhere button')].find(e=>e.textContent.trim()==='Cancel').click()");await wait("!document.querySelector('#sign-out-everywhere').open");assert.equal(sessionKind,'full','Cancelling must end nothing');
 await click('Sign out everywhere');await wait("document.querySelector('#sign-out-everywhere').open");await click('Sign out of everything');
 await wait("location.pathname==='/login'");assert.equal(sessionKind,'none');sessionKind='full';
 // People who are not operators get no application page, and the page asks the server nothing.
 for(const hidden of ['/console/applications','/console/applications/new',route]) {
  await goto(hidden);await wait("document.body.innerText.includes('404')");
  assert.equal(await evaluate("document.querySelectorAll('a[href^=\"/console/applications\"]').length"),0);
 }
 assert(!requests.some(value=>value.path.startsWith('/v1/applications')));
 await goto('/account/apps');await wait("document.body.innerText.includes('Jobs reader') && document.body.innerText.includes('runs:read')");
 assert(await evaluate("document.body.innerText.includes('Every approved connection receives your account ID (sub) in issued tokens.') && document.body.innerText.includes('Your display name, and the page, picture and website that you made public (locale is not shared)')"),'Connected apps must display baseline sub disclosure and accurate visible scope descriptions');
 assert(await evaluate("document.body.innerText.includes('Jobs application')"),'The application must be named');
 await click('Revoke access');await wait("document.querySelector('dialog[open]') && document.body.innerText.includes('Permesi stops sharing profile data immediately')");
 await click('Revoke access');await wait("document.body.innerText.includes('No saved application access on this page.') && document.body.innerText.includes('Revoked saved access for Jobs reader.')");
 assert.equal(savedGrants.length,0);
 await checkSecuritySettings({goto,wait,click,fill,evaluate,call,requests});
 await checkPasskeyRegistration({goto,wait,click,fill,evaluate,requests});
 sessionKind='none';await checkPasskeySignIn({goto,wait,click,evaluate,requests});sessionKind='full';
 await checkProviderSignIn({goto,wait,click,evaluate,requests,session:kind=>{sessionKind=kind;}});
 await checkProviderChoice({goto,wait,click,evaluate,requests,screenshots,session:kind=>{sessionKind=kind;}});
 await checkFreshSignIn({goto,wait,click,evaluate,requests,screenshots,session:kind=>{sessionKind=kind;}});
 await checkProviderConnection({goto,wait,click,evaluate,requests});
 await checkManyProviders({goto,wait,click,evaluate,screenshots,session:kind=>{sessionKind=kind;}});
 sessionIsOperator=true;await checkProviderSettings({goto,wait,click,fill,evaluate,call,requests,screenshots});
 await checkServers({goto,wait,click,fill,evaluate,call,requests,screenshots});sessionIsOperator=false;
 await checkWithoutPassword({goto,wait,click,evaluate,requests,screenshots,account:kind=>{sessionAccount=kind;}});
 // Applications: an empty list, a creation that needs every answer, and the values shown once.
 sessionIsOperator=true;
 await goto('/account');await wait("document.querySelector('aside a[href=\"/console/applications\"]')");
 assert(await evaluate("document.querySelector('aside a[href=\"/account\"][aria-current=\"page\"]')!==null"),'Operators keep the side navigation');
 assert(await evaluate("document.querySelector('#first-operator')===null"));
 // The administration list stands in for the side navigation where a phone hides it, with the same links.
 const administrationShown=()=>evaluate("document.querySelector('#administration-heading').getClientRects().length>0");
 assert(!await administrationShown(),'The side navigation already shows the administration links');
 assert.deepEqual(await evaluate("[...document.querySelectorAll('section[aria-labelledby=administration-heading] a')].map(e=>e.getAttribute('href'))"),await evaluate("[...document.querySelectorAll('aside a[href^=\"/console/\"]')].map(e=>e.getAttribute('href'))"));
 await call('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:false});await delay(100);
 assert(await administrationShown());
 // Direct load of /account/profile must mark exactly one current page in desktop sidebar and mobile menu.
 await goto('/account/profile');await wait("document.body.innerText.includes('Basic info')");
 assert.equal(await evaluate("document.querySelectorAll('aside a[aria-current=\"page\"]').length"),1,'Direct load of /account/profile must mark only one desktop sidebar link current');
 assert.equal(await evaluate("document.querySelector('aside a[aria-current=\"page\"]').getAttribute('href')"),'/account/profile');
 await call('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:false});await delay(100);
 await click('Open main menu');
 await wait("document.querySelectorAll('#navbar-default a[aria-current=\"page\"]').length === 1");
 assert.equal(await evaluate("document.querySelector('#navbar-default a[aria-current=\"page\"]').getAttribute('href')"),'/account/profile','Direct load of /account/profile must mark only one mobile menu link current');
 await click('Close main menu');
 await call('Emulation.setDeviceMetricsOverride',{width:1280,height:950,deviceScaleFactor:1,mobile:false});
 await goto('/account');await wait("document.querySelector('aside a[href=\"/console/applications\"]')");
 assert.equal(await evaluate('window.PERMESI_CONFIG.token_base_url'),origin,'Admission requests must stay on the owned fixture origin');
 await screenshots('account-overview');
 await goto('/console');await wait("location.pathname==='/console/applications' && document.body.innerText.includes('No applications yet')");
 assert.equal(await evaluate("document.querySelectorAll('aside a[aria-current=\"page\"]').length"),1);
 await click('Create application');await wait("document.querySelector('#create-application')");
 const pick=(name,value)=>evaluate(`document.querySelector('input[name=${name}][value=${value}]').click()`);
 const creations=()=>requests.filter(value=>value.path==='/v1/applications'&&value.method==='POST');
 assert.equal(await evaluate("document.querySelectorAll('input[name=access]:checked').length"),0,'Who can sign in has no preselected answer');
 assert.equal(await evaluate("document.querySelectorAll('input[name=scope]:checked').length"),0,'Profile and address are asked for only when chosen');
 await fill('application-name','Crono');await fill('application-redirect','https://crono.example/callback');
 await wait("document.querySelector('#sign-in-preview').innerText.includes('Crono') && document.querySelector('#sign-in-preview').innerText.includes('Secured by Permesi')");
 await click('Create application');await delay(150);
 assert.equal(creations().length,0,'Nothing is created without an answer to who can sign in');
 await pick('access','assigned');await wait("document.querySelector('#sign-in-preview').innerText.includes('Only people you add')");
 await screenshots('application-create');
 // A refusal and an old sign-in both keep what was typed.
 refuseCreation=true;await click('Create application');await wait("document.querySelector('#create-application-error').innerText.includes('Redirect URI')");refuseCreation=false;
 loseCreation=true;await click('Create application');await wait("document.querySelector('#create-application-error').innerText.includes('Look at the list of applications')");loseCreation=false;
 requireRecentApplicationAuthentication=true;await click('Create application');await wait("document.querySelector('#create-application-reauth').open");
 await evaluate("[...document.querySelectorAll('#create-application-reauth button')].find(e=>e.textContent==='Cancel').click()");
 await wait("!document.querySelector('#create-application-reauth').open");requireRecentApplicationAuthentication=false;
 assert.deepEqual(await evaluate("[document.querySelector('#application-name').value,document.querySelector('#application-redirect').value,document.querySelector('input[name=access]:checked').value]"),['Crono','https://crono.example/callback','assigned']);
 assert.equal(application,null);
 await click('Create application');await wait("document.querySelector('#one-time-client-secret')");
 assert.deepEqual(creations().at(-1).input,{name:'Crono',access:'assigned',client:{client_type:'confidential',redirect_uris:['https://crono.example/callback'],scopes:['openid']}});
 assert.deepEqual(await evaluate("['created-issuer','created-client-id','created-audience'].map(id=>document.getElementById(id).textContent)"),['https://issuer.example.test',clientId,`https://issuer.example.test/apps/${app}`]);
 const createdSecret=await evaluate("document.querySelector('#one-time-client-secret').textContent");
 assert(!await evaluate(`location.href.includes(${JSON.stringify(createdSecret)}) || Object.values(localStorage).concat(Object.values(sessionStorage)).some(value=>value.includes(${JSON.stringify(createdSecret)}))`),'Secret must never reach browser storage or URL');
 await screenshots('application-created');
 await leaveAndReturn();
 assert(!await evaluate(`document.documentElement.innerHTML.includes(${JSON.stringify(createdSecret)})`),'Back from another site must not show the secret again');
 assert.equal(await evaluate("document.querySelector('#created-client-id').textContent"),clientId,'The other values stay');
 await click('Add people');await wait(`location.pathname==='${route}/people' && document.body.innerText.includes('Nobody added yet')`);
 await evaluate('history.back()');await wait("document.querySelector('#create-application')");
 assert(!await evaluate(`document.documentElement.innerHTML.includes(${JSON.stringify(createdSecret)})`),'Going back must not show the secret again');
 // Who can sign in: every change says what it does and is sent only after a confirmation.
 await goto(`${route}/people`);await wait("document.body.innerText.includes('Nobody added yet')");
 await fill('add-person','nobody@example.test');await click('Add person');await wait("document.querySelector('#access-change').open");
 await click('Confirm');await wait("document.querySelector('#access-change-error').innerText.includes('or ask the person to sign up')");await click('Cancel');
 await fill('add-person','alice@example.test');requireRecentApplicationAuthentication=true;await click('Add person');
 await wait("document.querySelector('#access-change').open && document.querySelector('#access-change').innerText.includes('alice@example.test can sign in from now on.')");
 await click('Confirm');await wait("document.querySelector('#access-reauth').open && !document.querySelector('#access-change').open");
 await click('Cancel');requireRecentApplicationAuthentication=false;assert.equal(people.length,0);
 await click('Add person');await click('Confirm');await wait("document.querySelector('ul[aria-label=People]')?.innerText.includes('Allowed')");
 assert.equal(await evaluate("document.querySelector('#add-person').value"),'');
 await wait("document.querySelector('ul[aria-label=\"Connected people\"]')?.innerText.includes('older@example.test')");
 await screenshots('application-people');
 await click('Block alice@example.test');await wait("document.querySelector('#access-change').innerText.includes('open sessions with this application end now')");
 assert.equal(people[0].status,'allowed','Nothing changes before the confirmation');
 await click('Confirm');await wait("document.querySelector('ul[aria-label=People]')?.innerText.includes('Blocked')");
 await wait("document.body.innerText.includes('Nobody is connected')");
 await click('Remove alice@example.test');await click('Confirm');await wait("document.body.innerText.includes('Nobody added yet')");
 await checkApplicationRules({goto,wait,click,fill,evaluate,requests,screenshots,route,api:`/v1/applications/${app}/rules`});
 await checkServerRules({goto,wait,click,fill,evaluate,requests,screenshots,route});
 await goto(`${route}/people`);await wait("document.body.innerText.includes('Nobody added yet')");
 await pick('access','everyone');await click('Save');await wait("document.querySelector('#access-change').innerText.includes('Every person with an account can sign in')");
 await click('Confirm');await wait("document.body.innerText.includes('No exceptions') && document.body.innerText.includes('Block person')");
 assert.equal(application.access,'everyone');
 // The header follows a saved change; pausing asks first and resuming wants a recent sign-in.
 await click('Overview');await wait("document.querySelector('#rename-application')");await captureMetadata('application-overview');
 await fill('rename-application','Crono jobs');await click('Save name');await wait("document.querySelector('main h1').textContent==='Crono jobs'");
 await fill('rename-application','Crono');await click('Save name');await wait("document.querySelector('main h1').textContent==='Crono'");
 await click('Pause sign-in');await wait("document.querySelector('#pause-application').open");assert.equal(application.disabled_at,null);
 await click('Pause sign-in');await wait("document.body.innerText.includes('Paused') && document.body.innerText.includes('Resume sign-in')");
 requireRecentApplicationAuthentication=true;await click('Resume sign-in');await wait("document.querySelector('#pause-application').open");await click('Resume sign-in');
 await wait("document.querySelector('#pause-reauth').open");await click('Cancel');assert(application.disabled_at);requireRecentApplicationAuthentication=false;
 await click('Resume sign-in');await wait("document.querySelector('#pause-application').open");await click('Resume sign-in');await wait("document.body.innerText.includes('Active') && document.body.innerText.includes('Pause sign-in')");
 // The list reads one page at a time.
 manyApplications=true;
 await goto('/console/applications');await wait("document.body.innerText.includes('Application 49')");
 assert(!await evaluate("document.body.innerText.includes('Crono')"),'The first page must not contain the row of the second one');
 await click('Next');await wait("document.body.innerText.includes('Crono')&&!document.body.innerText.includes('Application 49')");
 await click('Previous');await wait("document.body.innerText.includes('Application 49')");
 manyApplications=false;
 await goto('/console/applications');await wait("document.body.innerText.includes('Crono')");await screenshots('applications');
 assert(!await evaluate("[...document.querySelectorAll('button')].some(e=>e.textContent==='Next')"),'A listing that fits on one page must not offer another');
 await checkMachines({goto,wait,click,fill,evaluate,call,requests,screenshots,route,leaveAndReturn,operator:allowed=>{sessionIsOperator=allowed;},pause:paused=>{application={...application,disabled_at:paused?time:null};}});
 await goto('/console/applications');await wait("document.body.innerText.includes('Crono')");
 await evaluateWith(href=>{[...document.querySelectorAll('a')].find(e=>e.getAttribute('href')===href).click();},route);await wait("document.querySelector('#rename-application')");
 const assertNavigation=async(section)=>{
  assert.equal(await evaluate("document.querySelector('nav[aria-label=Application] a[aria-current=page]').getAttribute('aria-label')"),section);
  assert(await evaluate("[...document.querySelectorAll('nav[aria-label=Application] a')].every(e=>e.querySelector('span[aria-hidden=true] svg.lucide') && e.querySelector('span:last-child').textContent.trim())"),'Navigation must retain labels and decorative Lucide icons');
 };
 await assertNavigation('Overview');
 clients=[];
 await click('Clients');await wait("document.body.innerText.includes('No OAuth clients')");
 await click('+ Create OAuth Client');await wait("document.querySelector('#create-oauth-client').open");
 assert.equal(await evaluate("document.activeElement.closest('dialog')?.id"),'create-oauth-client');
 await evaluate("(()=>{const dialog=document.querySelector('#create-oauth-client');dialog.close();dialog.showModal();})()");await delay(100);
 assert(await evaluate("document.querySelector('#create-oauth-client').open"),'A queued close from an earlier opening must not dismiss a reopened dialog');
 const bounds=await evaluate("(()=>{const r=document.querySelector('#create-oauth-client').getBoundingClientRect();return {left:r.left,top:r.top,width:r.width,height:r.height,viewport:window.innerWidth}})()");
 console.log('Dialog bounds:',bounds);
 assert(Math.abs(bounds.left-(bounds.viewport-bounds.width)/2)<2,'Dialog must be centered horizontally');
 await fill('oauth-client-name','crono-web');await click('Create Client');
 await wait("document.body.innerText.includes('Allowed Scopes')");
 await assertNavigation('Clients');
 assert(!await evaluate("document.querySelector('#credential-heading')"),'Public clients must have no secret controls');
 assert(!await evaluate("document.body.innerText.includes('internal-row-id')"));
 await evaluate("Object.defineProperty(navigator, 'clipboard', {configurable:true,value:{writeText:async(value)=>{window.copiedValue=value;}}})");
 await click('Copy');await wait("document.body.innerText.includes('Copied.')");
 assert.equal(await evaluate('window.copiedValue'),clientId,'Clipboard must receive the entire original identifier');
 assert(await evaluate(`document.querySelector('button[aria-label="Copy client ID"]').textContent.trim()==='Copy' && document.querySelector('button[aria-label="Copy client ID"] path')?.getAttribute('d')==='M20 6 9 17l-5-5' && [...document.querySelectorAll('time')].some(e=>e.getAttribute('datetime')===${JSON.stringify(time)} && e.textContent==='Oct 5, 2026 · 07:04 UTC' && e.title==='2026-10-05T07:04:00.000Z')`),'Client detail must retain labelled copy feedback and readable UTC metadata');
 assert(await evaluate("[...document.querySelectorAll('dt')].filter(e=>['Client ID','Type','Status','Created'].includes(e.textContent)).every(e=>e.getClientRects().length && getComputedStyle(e).position!=='absolute')"),'Metadata labels must be visible');
 await evaluate("navigator.clipboard.writeText=async()=>{throw new Error('Fixture clipboard denied')}");
 await click('Copy');await wait("[...document.querySelectorAll('[role=status]')].some(e=>e.innerText.includes('Copy failed.') && e.getClientRects().length)");
 assert(await evaluate("document.querySelector('button[aria-label=\"Copy client ID\"] path')?.getAttribute('d')!=='M20 6 9 17l-5-5'"),'A failed retry must remove previous success feedback');
 await evaluate("delete navigator.clipboard");
 await click('Clients');await wait("[...document.querySelectorAll('h3')].some(e=>e.textContent==='crono-web')");
 assert(await evaluateWith((href,id)=>{const card=[...document.querySelectorAll('a')].find(e=>e.getAttribute('href')===href);return card && !card.querySelector('button') && !card.textContent.includes(id) && card.querySelector('time')?.textContent==='Oct 5, 2026 · 07:04 UTC' && card.textContent.includes('Public') && card.textContent.includes('Active');},`${route}/clients/${clientId}`,clientId),'Client link cards must show names, type, status and readable dates without nested copy actions');
 assert(await evaluateWith(name => {
   const title = [...document.querySelectorAll('h3')].find(heading => heading.textContent === name);
   const titleBounds = title.getBoundingClientRect();
   const iconBounds = title.previousElementSibling.querySelector('svg').getBoundingClientRect();
   return Math.abs((titleBounds.top + titleBounds.height / 2) - (iconBounds.top + iconBounds.height / 2)) <= 1;
 }, 'crono-web'), 'The key icon must be vertically centered with the OAuth client name');
 await call('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:false});assert(await evaluate('document.documentElement.scrollWidth <= 390'),'OAuth client cards must fit narrow screens');
 await call('Emulation.setDeviceMetricsOverride',{width:1280,height:950,deviceScaleFactor:1,mobile:false});
 await evaluateWith(href=>{[...document.querySelectorAll('a')].find(e=>e.getAttribute('href')===href).click();},`${route}/clients/${clientId}`);await wait("document.body.innerText.includes('Allowed Scopes')");
 await fill('redirect-uri-input','https://EXAMPLE:443/a/../callback?x=%2f#fragment');await click('Add URI');await click('Save Redirect URIs');
 await wait("document.querySelector('#redirect-error').innerText.includes('invalid characters')");
 assert.equal(redirects.length,0);
 assert(await evaluate("document.body.innerText.includes('https://EXAMPLE:443/a/../callback?x=%2f#fragment')"));
 await click('Remove');await fill('redirect-uri-input','https://EXAMPLE:443/a/../callback?x=%2f');await click('Add URI');
 // An old sign-in asks for the password, keeps the draft and never saves on its own.
 requireRecentClientAuthentication=true;await click('Save Redirect URIs');await wait("document.querySelector('#redirect-reauth').open");
 await fill('redirect-reauth-password','wrong password');await click('Verify Password');
 await wait("document.querySelector('#redirect-reauth-error').innerText.includes('not correct')");
 assert(await evaluate("document.querySelector('#redirect-reauth').open && document.querySelector('#redirect-reauth-password').value===''"),'A rejected password must be cleared and the dialog kept');
 await evaluate("[...document.querySelectorAll('#redirect-reauth button')].find(e=>e.textContent==='Cancel').click()");
 await wait("!document.querySelector('#redirect-reauth').open && document.body.innerText.includes('Pending add')");
 assert.equal(redirects.length,0);requireRecentClientAuthentication=false;await click('Save Redirect URIs');
 await wait("document.body.innerText.includes('Redirect URIs saved.')");assert.equal(redirects[0],'https://EXAMPLE:443/a/../callback?x=%2f');
 await evaluate("[...document.querySelectorAll('input[type=checkbox]')].find(e=>e.closest('label').textContent.startsWith('openid')).click()");await click('Save Allowed Scopes');await wait("document.body.innerText.includes('Allowed scopes saved.')");assert.deepEqual(allowed,['openid']);
 assert.equal(await evaluate("getComputedStyle([...document.querySelectorAll('button')].find(e=>e.textContent==='Save Redirect URIs')).cursor"),'not-allowed');
 await fill('redirect-uri-input','https://example/second');await click('Add URI');
 await wait("document.body.innerText.includes('Pending add') && document.body.innerText.includes('Unsaved changes (1 to add)') && document.body.innerText.includes('revokes existing saved user grants')");
 await click('Save Redirect URIs');await wait("document.body.innerText.includes('Redirect URIs saved.')");
 await evaluate("[...document.querySelectorAll('button')].find(e=>e.getAttribute('aria-label')==='Remove redirect URI https://EXAMPLE:443/a/../callback?x=%2f').click()");
 await wait("document.body.innerText.includes('Pending removal') && document.body.innerText.includes('Unsaved changes (1 to remove)')");
 await click('Undo removal');
 assert(await evaluate("[...document.querySelectorAll('button')].find(e=>e.textContent==='Save Redirect URIs').disabled"),'Undoing a staged removal must restore clean state');
 await evaluate("[...document.querySelectorAll('button')].find(e=>e.getAttribute('aria-label')==='Remove redirect URI https://EXAMPLE:443/a/../callback?x=%2f').click()");
 await fill('redirect-uri-input','https://EXAMPLE:443/a/../callback?x=%2f');await click('Add URI');
 assert(await evaluate("[...document.querySelectorAll('button')].find(e=>e.textContent==='Save Redirect URIs').disabled"),'Unchanged URI set must not be saved');
 // Scope editor exposes pending state and supports Discard changes without mutating server state.
 await evaluate("[...document.querySelectorAll('input[type=checkbox]')].find(e=>e.closest('label').textContent.startsWith('openid')).click()");
 await wait("document.body.innerText.includes('Pending removal') && document.body.innerText.includes('Unsaved changes (1 to remove)')");
 await click('Discard changes');
 assert(await evaluate("[...document.querySelectorAll('button')].find(e=>e.textContent==='Save Allowed Scopes').disabled"),'Discarding scope edits must return to saved state');
 // Following a link inside the console asks before it discards a draft.
 {
  const followLink=()=>evaluateWith(href=>{[...document.querySelectorAll('a')].find(e=>e.getAttribute('href')===href).click();},`${route}/clients`);
  const answerWith=answer=>evaluateWith(answer=>{window.leaveQuestions=0;window.confirm=()=>{window.leaveQuestions+=1;return answer;};},answer);
  const here=`location.pathname===${JSON.stringify(`${route}/clients/${clientId}`)}`;
  await fill('redirect-uri-input','https://example/draft');await click('Add URI');await wait("document.body.innerText.includes('Pending add')");
  await answerWith(false);await followLink();
  assert(await evaluate(`${here} && window.leaveQuestions===1 && document.body.innerText.includes('https://example/draft')`),'Declining must keep the page and its draft');
  const logouts=()=>requests.filter(value=>value.path==='/v1/auth/logout').length;
  const before=logouts();await click('Sign Out');await delay(100);
  assert(await evaluate(`${here} && window.leaveQuestions===2 && document.body.innerText.includes('https://example/draft')`),'Declining to sign out must keep the page and its draft');
  assert.equal(logouts(),before,'Declining to sign out must keep the session');
  await evaluateWith(()=>{const link=document.createElement('a');link.id='same-page';link.href=location.pathname+'#main';link.textContent='same page';document.body.append(link);link.addEventListener('click',event=>event.preventDefault());link.click();link.remove();});
  assert.equal(await evaluate('window.leaveQuestions'),2,'A link to the current page discards nothing');
  await answerWith(true);await followLink();
  await wait(`location.pathname===${JSON.stringify(`${route}/clients`)}`);
  assert.equal(await evaluate('window.leaveQuestions'),1,'Leaving asks once');
  assert(!redirects.includes('https://example/draft'),'A discarded draft is never saved');
  const reopen=async()=>{await wait(`document.querySelector('a[href="${route}/clients/${clientId}"]')`);await evaluateWith(href=>{[...document.querySelectorAll('a')].find(e=>e.getAttribute('href')===href).click();},`${route}/clients/${clientId}`);await wait("document.body.innerText.includes('Allowed Scopes')");};
  await reopen();await answerWith(false);await followLink();
  await wait(`location.pathname===${JSON.stringify(`${route}/clients`)}`);
  assert.equal(await evaluate('window.leaveQuestions'),0,'A page without a draft is left without a question');
  await reopen();
 }
 await fill('client-edit-name','renamed-web');await click('Save Name');await wait("document.body.innerText.includes('Client name saved.')");
 await fill('sign-out-address','https://app.example/signed-out');await wait("document.body.innerText.includes('sign-out address modified')");
 requireRecentApplicationAuthentication=true;await click('Save Sign-out Address');await wait("document.querySelector('#sign-out-address-reauth').open");assert(!clients[0].backchannel_logout_uri);
 await evaluate("[...document.querySelectorAll('#sign-out-address-reauth button')].find(e=>e.textContent==='Cancel').click()");await wait("!document.querySelector('#sign-out-address-reauth').open");requireRecentApplicationAuthentication=false;
 await click('Save Sign-out Address');await wait("document.body.innerText.includes('Sign-out address saved.')");assert.equal(clients[0].backchannel_logout_uri,'https://app.example/signed-out');
 await fill('sign-out-address','');await click('Save Sign-out Address');await wait("document.body.innerText.includes('Sign-out address removed.')");assert.equal(clients[0].backchannel_logout_uri,null);
 await evaluate('window.scrollTo(0, 0)');
 const themeEdge = await evaluateWith(() => {
  const toggle = document.querySelector('#theme-toggle');
  const account = document.querySelector('#navbar-default');
  const signOut = [...account.querySelectorAll('button')].find(button => button.textContent.trim() === 'Sign Out');
  const email = [...account.querySelectorAll('a')].find(link => link.textContent.includes('@'));
  const themeIcon = [...toggle.querySelectorAll('svg')].find(icon => icon.getClientRects().length);
  const hitArea = toggle.getBoundingClientRect();
  const circle = toggle.firstElementChild.getBoundingClientRect();
  const center = rect => rect.top + rect.height / 2;
  const horizontalCenter = rect => rect.left + rect.width / 2;
  if (hitArea.width !== 44 || hitArea.height !== 44 || circle.width !== 36 || circle.height !== 36) throw Error('The 36px theme circle must sit inside a 44px button');
  const icon = themeIcon.getBoundingClientRect();
  if ([circle, icon].some(rect => center(rect) !== center(hitArea) || horizontalCenter(rect) !== horizontalCenter(hitArea))) throw Error('The theme circle and icon must be centered inside the button');
  const dividers = [toggle.nextElementSibling, email.nextElementSibling];
  if (dividers[0].nextElementSibling !== account || account.parentElement.lastElementChild !== account || dividers[1].nextElementSibling !== signOut) throw Error('A divider must separate the theme icon, email, and Sign Out');
  const sequence = [circle, ...[dividers[0], email, dividers[1], signOut].map(element => element.getBoundingClientRect())];
  if (sequence[1].width !== 1 || sequence[3].width !== 1 || sequence[1].height === 0 || sequence[1].height !== sequence[3].height || getComputedStyle(dividers[0]).backgroundColor !== getComputedStyle(dividers[1]).backgroundColor) throw Error('Account dividers must match');
  const gaps = sequence.slice(1).map((rect, index) => rect.left - sequence[index].right);
  if (gaps[0] < 8 || gaps.slice(1).some(gap => gap <= 0 || Math.abs(gap - gaps[1]) > 1)) throw Error('The theme circle must clear the first divider and account actions must have matching gaps');
  if (sequence.some(rect => Math.abs(center(rect) - center(sequence[0])) > 1)) throw Error('Header actions must share a vertical center');
  return {x: hitArea.left + 2, y: center(hitArea)};
 });
 assert(await evaluate("matchMedia('(hover: hover)').matches"),'The browser fixture must support hover');
 await call('Input.dispatchMouseEvent',{type:'mouseMoved',...themeEdge});
 await wait("getComputedStyle(document.querySelector('#theme-toggle > span')).backgroundColor !== 'rgba(0, 0, 0, 0)'");
 await call('Input.dispatchMouseEvent',{type:'mouseMoved',x:0,y:0});
 await evaluate("document.querySelector('header a').focus()");
 await call('Input.dispatchKeyEvent',{type:'keyDown',key:'Tab',code:'Tab',windowsVirtualKeyCode:9});
 await call('Input.dispatchKeyEvent',{type:'keyUp',key:'Tab',code:'Tab',windowsVirtualKeyCode:9});
 assert(await evaluate(`(() => {
  const toggle = document.activeElement;
  const focus = getComputedStyle(toggle.firstElementChild);
  return toggle.id === 'theme-toggle' && focus.outlineStyle === 'solid' && focus.outlineWidth === '2px' && focus.outlineOffset === '-2px';
 })()`), 'Keyboard focus must stay inside the theme circle');
 await evaluate('document.activeElement.blur()');
 const desktop=await call('Page.captureScreenshot',{format:'png',captureBeyondViewport:true});workspace.writeScreenshot('permesi-oauth-ui-client-desktop.png',Buffer.from(desktop.data,'base64'));
 await call('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:false});await delay(400);
 assert(await evaluate('document.documentElement.scrollWidth <= 390'), 'Mobile page overflows the configured 390px viewport');
 const mobile=await call('Page.captureScreenshot',{format:'png',captureBeyondViewport:true});workspace.writeScreenshot('permesi-oauth-ui-client-mobile.png',Buffer.from(mobile.data,'base64'));
 denyNextLifecycle=true;await click('Disable Client');await wait("document.querySelector('#client-lifecycle').open");await click('Confirm');
 for(let i=0;i<2;i++){await call('Input.dispatchKeyEvent',{type:'keyDown',key:'Escape',code:'Escape',windowsVirtualKeyCode:27});await call('Input.dispatchKeyEvent',{type:'keyUp',key:'Escape',code:'Escape',windowsVirtualKeyCode:27});}
 await evaluate("document.querySelector('#client-lifecycle').close()");await delay(150);
 assert(await evaluate("document.querySelector('#client-lifecycle').open"),'Busy dialog must reopen after a forced browser close');
 await wait("document.querySelector('#lifecycle-error').innerText.includes('may not manage it')");assert(await evaluate("document.querySelector('#client-lifecycle').open"),'Failed lifecycle request must remain visible');await click('Cancel');
 await click('Disable Client');await wait("document.querySelector('#client-lifecycle').open");await click('Confirm');await wait("document.body.innerText.includes('Enable Client')");assert(clients[0].disabled_at);
 requireRecentApplicationAuthentication=true;await click('Enable Client');await wait("document.querySelector('#client-lifecycle').open");await click('Confirm');
 await wait("document.querySelector('#client-reauth').open&&!document.querySelector('#client-lifecycle').open");assert(clients[0].disabled_at,'An old sign-in does not enable a client');
 await evaluate("[...document.querySelectorAll('#client-reauth button')].find(e=>e.textContent==='Cancel').click()");await wait("!document.querySelector('#client-reauth').open");requireRecentApplicationAuthentication=false;
 await click('Enable Client');await wait("document.querySelector('#client-lifecycle').open");await click('Confirm');await wait("document.body.innerText.includes('Disable Client')");assert.equal(clients[0].disabled_at,null);
 await call('Emulation.setEmulatedMedia',{features:[{name:'prefers-color-scheme',value:'light'}]});
 const lightCardColor=await evaluate("getComputedStyle(document.querySelector('#client-settings-heading').closest('section')).backgroundColor");
 const lightTextColor=await evaluate("getComputedStyle(document.querySelector('#client-settings-heading')).color");
 await call('Emulation.setEmulatedMedia',{features:[{name:'prefers-color-scheme',value:'dark'}]});
 await delay(100);
 assert(await evaluate("matchMedia('(prefers-color-scheme: dark)').matches"));
 assert.notEqual(await evaluate("getComputedStyle(document.querySelector('#client-settings-heading').closest('section')).backgroundColor"), lightCardColor, 'Cards must render the dark theme');
 assert.notEqual(await evaluate("getComputedStyle(document.querySelector('#client-settings-heading')).color"), lightTextColor, 'Headings must remain readable in dark mode');
 const dark=await call('Page.captureScreenshot',{format:'png',captureBeyondViewport:true});workspace.writeScreenshot('permesi-oauth-ui-client-dark.png',Buffer.from(dark.data,'base64'));
 await evaluate("document.querySelector('#theme-toggle').focus()");
 assert(await evaluate(`(() => {
  const button = document.activeElement;
  const bounds = button.getBoundingClientRect();
  return button.id === 'theme-toggle' && bounds.width >= 44 && bounds.right <= innerWidth;
 })()`), 'The theme button must be available without opening the mobile menu');
 await call('Input.dispatchKeyEvent',{type:'keyDown',key:'Enter',code:'Enter',text:'\r',windowsVirtualKeyCode:13});
 await call('Input.dispatchKeyEvent',{type:'keyUp',key:'Enter',code:'Enter',windowsVirtualKeyCode:13});
 await wait("getComputedStyle(document.documentElement).colorScheme === 'light'");
 assert.equal(await evaluate("getComputedStyle(document.querySelector('#client-settings-heading').closest('section')).backgroundColor"),lightCardColor,'A light override must win over the system dark preference');
 await goto(`${route}/clients/${clientId}?theme-check=reload`);
 await wait("location.search === '?theme-check=reload' && document.querySelector('#client-settings-heading')");
 assert.equal(await evaluate("getComputedStyle(document.documentElement).colorScheme"),'light','The chosen theme must survive a reload');
 await call('Emulation.setEmulatedMedia',{features:[{name:'prefers-color-scheme',value:'light'}]});
 await evaluate("document.querySelector('#theme-toggle').click()");
 await wait("getComputedStyle(document.documentElement).colorScheme === 'dark'");
 assert.notEqual(await evaluate("getComputedStyle(document.querySelector('#client-settings-heading').closest('section')).backgroundColor"),lightCardColor,'A dark override must win over the system light preference');
 await evaluate("localStorage.removeItem('permesi.theme'); document.documentElement.removeAttribute('data-theme')");
 await call('Emulation.setEmulatedMedia',{features:[]});
 await click('Scopes');await wait("document.body.innerText.includes('No application scopes')");await assertNavigation('Scopes');
 assert(await evaluate("[...document.querySelectorAll('h3')].filter(e=>['openid','profile','email','address','phone','offline_access'].includes(e.textContent)).every(e=>!e.closest('div.rounded-lg').querySelector('button'))"),'System OIDC scopes must remain immutable');
 await click('+ Create Scope');await wait("document.querySelector('#create-oauth-scope').open");
 await fill('scope-resource','users');await fill('scope-action','invite');await click('Create Scope');await wait("document.querySelector('#create-scope-error').innerText.includes('reserved')");assert.equal(await evaluate("document.getElementById('scope-resource').value"),'users');
 await fill('scope-resource','jobs');await fill('scope-action','read:all');await click('Create Scope');await wait("document.querySelector('#create-scope-error').innerText.includes('without colons')");
 assert.equal(requests.filter(value=>value.method==='POST'&&value.path===`${base}/scopes`).length,0);
 await fill('scope-action','read');assert.equal(await evaluate("document.querySelector('#create-scope-error').textContent"),'');assert.equal(await evaluate("document.querySelector('#scope-preview').textContent"),'OAuth scope: jobs:read');
 await fill('scope-description','Read scheduled jobs');
 const creation=await call('Page.captureScreenshot',{format:'png',captureBeyondViewport:true});workspace.writeScreenshot('permesi-resource-action-create.png',Buffer.from(creation.data,'base64'));
 await click('Create Scope');await wait("document.body.innerText.includes('Read scheduled jobs')");
 assert.deepEqual(requests.find(value=>value.method==='POST'&&value.path===`${base}/scopes`).input,{name:'jobs:read',description:'Read scheduled jobs'});
 assert(await evaluate("[...document.querySelectorAll('dt')].some(e=>e.textContent==='Resource' && e.nextElementSibling.textContent==='jobs') && [...document.querySelectorAll('dt')].some(e=>e.textContent==='Action' && e.nextElementSibling.textContent==='read')"),'Scope registry must show derived resource and action');
 assert(await evaluate("[...document.querySelectorAll('h3')].find(e=>e.textContent==='jobs:read').closest('div.rounded-lg').querySelector('time').textContent==='Oct 5, 2026 · 07:04 UTC'"),'Scope registry dates must be readable');
 const scopeList=await call('Page.captureScreenshot',{format:'png',captureBeyondViewport:true});workspace.writeScreenshot('permesi-resource-action-scopes.png',Buffer.from(scopeList.data,'base64'));
 const scopeActions=()=>`(()=>{const row=[...document.querySelectorAll('h3')].find(e=>e.textContent==='jobs:read').closest('div.rounded-lg');return [...row.querySelectorAll('button')].filter(e=>!e.closest('dialog'));})()`;
 assert.deepEqual(await evaluate(`${scopeActions()}.map(e=>{const label=e.cloneNode(true);label.querySelectorAll('[aria-hidden=true]').forEach(n=>n.remove());return {label:label.textContent.trim(),icon:!!e.querySelector('span[aria-hidden=true] svg.lucide')};})`),[{label:'Edit',icon:true},{label:'Delete',icon:true}]);
 assert.equal(await evaluate("[...document.querySelectorAll('button')].filter(e=>e.getClientRects().length&&/^(edit|delete)$/.test(e.textContent.trim())).length"),0,'Populated scopes must not expose lowercase icon ligature words');
 const scopeColors=await evaluate(`${scopeActions()}.map(e=>getComputedStyle(e).color)`);assert.notEqual(scopeColors[0],scopeColors[1],'Delete must visibly communicate destructive intent');
 await call('Emulation.setEmulatedMedia',{features:[{name:'prefers-color-scheme',value:'dark'}]});await delay(100);
 assert.notEqual(await evaluate(`${scopeActions()}[1] && getComputedStyle(${scopeActions()}[1]).color`),scopeColors[1],'Destructive action must adapt to dark mode');
 await call('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:false});assert(await evaluate('document.documentElement.scrollWidth <= 390'),'Scope actions must fit mobile');
 const destructiveContrast=await evaluate(`(()=>{const action=${scopeActions()}[1];const luminance=color=>{const canvas=document.createElement('canvas');canvas.width=1;canvas.height=1;const context=canvas.getContext('2d',{colorSpace:'srgb'});context.fillStyle=color;context.fillRect(0,0,1,1);const channels=[...context.getImageData(0,0,1,1).data].slice(0,3).map(value=>value/255).map(value=>value<=0.04045?value/12.92:((value+0.055)/1.055)**2.4);return 0.2126*channels[0]+0.7152*channels[1]+0.0722*channels[2];};const fg=luminance(getComputedStyle(action).color),bg=luminance(getComputedStyle(action.closest('div.rounded-lg')).backgroundColor);return (Math.max(fg,bg)+0.05)/(Math.min(fg,bg)+0.05);})()`);
 console.log('Dark destructive scope contrast:',destructiveContrast);
 assert(destructiveContrast>=4.5,'Destructive scope labels must have readable dark-mode contrast');
 const scopeDarkMobile=await call('Page.captureScreenshot',{format:'png',captureBeyondViewport:true});workspace.writeScreenshot('permesi-scope-actions-dark-mobile.png',Buffer.from(scopeDarkMobile.data,'base64'));

 await evaluate(`${scopeActions()}[0].focus()`);assert(await evaluate(`document.activeElement===${scopeActions()}[0]`),'Edit action must accept keyboard focus');await call('Input.dispatchKeyEvent',{type:'keyDown',key:'Enter',code:'Enter',text:'\r',unmodifiedText:'\r',windowsVirtualKeyCode:13});await call('Input.dispatchKeyEvent',{type:'keyUp',key:'Enter',code:'Enter',windowsVirtualKeyCode:13});
 await wait("document.querySelector('#edit-scope-scope-api').open");assert(await evaluate("!!document.querySelector('#edit-scope-scope-api h2 span[aria-hidden=true] svg.lucide')"));
 await call('Input.dispatchKeyEvent',{type:'keyDown',key:'Escape',code:'Escape',windowsVirtualKeyCode:27});await call('Input.dispatchKeyEvent',{type:'keyUp',key:'Escape',code:'Escape',windowsVirtualKeyCode:27});await wait("!document.querySelector('#edit-scope-scope-api').open");
 assert.equal(await evaluate('document.activeElement.textContent.trim()'),'Edit','Escape must restore focus to scope action');
 await call('Emulation.setDeviceMetricsOverride',{width:1280,height:950,deviceScaleFactor:1,mobile:false});await call('Emulation.setEmulatedMedia',{features:[]});
 await click('Edit');await wait("document.querySelector('#edit-scope-scope-api').open");await fill('scope-description-scope-api','Read jobs and execution history');await click('Save Description');await wait("document.body.innerText.includes('Read jobs and execution history')");
 await goto(`${route}/clients/${clientId}`);await wait("document.body.innerText.includes('Allowed Scopes')");
 assert(await evaluate("[...document.querySelectorAll('#allowed-scopes-heading + p + form fieldset legend')].some(e=>e.textContent==='jobs') && document.querySelector('input[value=\"jobs:read\"]').closest('label').textContent.startsWith('read')"),'Client scopes must group by resource and display their action');
 await evaluate("[...document.querySelectorAll('input[type=checkbox]')].find(e=>e.value==='jobs:read').click()");await click('Save Allowed Scopes');await wait("document.body.innerText.includes('Allowed scopes saved.')");assert(allowed.includes('jobs:read'));
 registry.push({id:'unsupported-scope',application_id:app,name:'old.opaque',description:'Previously configured',kind:'application',created_at:time,updated_at:time});allowed.push('old.opaque');
 await goto(`${route}/clients/${clientId}`);await wait("document.body.innerText.includes('These configured scopes are unavailable')");
 assert(!await evaluate("document.querySelector('input[value=\"old.opaque\"]')"));
 assert(await evaluate("[...document.querySelectorAll('button')].find(e=>e.textContent==='Save Allowed Scopes').disabled"));
 await click('Remove unavailable scope old.opaque');assert(allowed.includes('old.opaque'),'Removal must stay in the draft until explicit Save');
 await click('Save Allowed Scopes');await wait("document.body.innerText.includes('Allowed scopes saved.')");assert(!allowed.includes('old.opaque'));registry=registry.filter(scope=>scope.name!=='old.opaque');
 await checkOutdatedScopes({goto,wait,click,fill,evaluate,requests,leaveAndReturn,page:`${route}/clients/${clientId}`,store:allowedStore});
 const assignment=await call('Page.captureScreenshot',{format:'png',captureBeyondViewport:true});workspace.writeScreenshot('permesi-resource-action-assignment.png',Buffer.from(assignment.data,'base64'));
 mutationForbidden=true;await fill('client-edit-name','must-stay-draft');await click('Save Name');await wait("document.querySelector('#client-settings-error').innerText.includes('may not manage it')");assert.equal(await evaluate("document.getElementById('client-edit-name').value"),'must-stay-draft');mutationForbidden=false;
 // The refused name is still a draft, so leaving through the navigation asks first.
 await evaluate('window.leaveQuestions=0;window.confirm=()=>{window.leaveQuestions+=1;return true;}');
 await click('Scopes');await wait("document.body.innerText.includes('Read jobs and execution history')");await assertNavigation('Scopes');assert.equal(await evaluate('window.leaveQuestions'),1,'A refused save must keep its unsaved state');await evaluate(`${scopeActions()}[1].focus()`);await call('Input.dispatchKeyEvent',{type:'keyDown',key:' ',code:'Space',text:' ',windowsVirtualKeyCode:32});await call('Input.dispatchKeyEvent',{type:'keyUp',key:' ',code:'Space',windowsVirtualKeyCode:32});await wait("document.querySelector('#delete-scope-scope-api').open");assert(await evaluate("!!document.querySelector('#delete-scope-scope-api h2 span[aria-hidden=true] svg.lucide')"));
 assert(await evaluate("[...document.querySelectorAll('#delete-scope-scope-api button')].find(e=>e.textContent==='Delete Scope').disabled"));await fill('scope-confirmation-scope-api','jobs:read');await click('Delete Scope');await wait("document.body.innerText.includes('No application scopes')");assert(!allowed.includes('jobs:read'));
 await goto(`${route}/clients/${clientId}`);await wait("document.body.innerText.includes('Allowed Scopes')");await click('Delete Client');await wait("document.querySelector('#client-delete').open");
 assert(await evaluate("[...document.querySelectorAll('#client-delete button')].find(e=>e.textContent==='Delete Client').disabled"));await fill('delete-client-confirmation',clientId);await click('Delete Client');await wait("document.body.innerText.includes('No OAuth clients')");
 assert(requests.filter(value=>value.method==='POST'&&value.path===`${base}/clients`).length===1);
 assert(!requests.some(value=>value.path.includes('internal-row-id')));
 // Confidential credential disclosure, rotation, response loss and server permission failures.
 await click('+ Create OAuth Client');await wait("document.querySelector('#create-oauth-client').open");
 await fill('oauth-client-name','confidential-worker');
 await evaluate("document.querySelector('input[name=client-type][value=confidential]').click()");await click('Create Client');
 await wait("document.body.innerText.includes('No usable client secrets.')");
 assert(await evaluate(`(() => {
   const controls = [...document.querySelectorAll('section[aria-labelledby="credential-heading"] button')];
   const create = controls.find(button => button.textContent.trim() === 'Create Secret');
   const refresh = controls.find(button => button.textContent.trim() === 'Refresh Secret Metadata');
   return refresh.getBoundingClientRect().top - create.getBoundingClientRect().bottom >= 12;
 })()`), 'Refresh Secret Metadata must have a visible gap below Create Secret');
 requireRecentClientAuthentication=true;await click('Create Secret');await click('Confirm Issuance');
 await wait("document.querySelector('#credential-reauth').open && !document.querySelector('#client-secret-issue').open");
 await evaluate("[...document.querySelectorAll('#credential-reauth button')].find(e=>e.textContent==='Cancel').click()");
 await wait("!document.querySelector('#credential-reauth').open");assert.equal(secrets.length,0);
 requireRecentClientAuthentication=false;
 delaySecretIssue=true;await click('Create Secret');await click('Confirm Issuance');
 await evaluate("[...document.querySelectorAll('#client-secret-issue button')].find(e=>e.textContent==='Issuing…').click()");
 await call('Input.dispatchKeyEvent',{type:'keyDown',key:'Escape',code:'Escape',windowsVirtualKeyCode:27});await call('Input.dispatchKeyEvent',{type:'keyUp',key:'Escape',code:'Escape',windowsVirtualKeyCode:27});
 await evaluate("document.querySelector('#client-secret-issue').close()");await delay(100);
 assert(await evaluate("document.querySelector('#client-secret-issue').open"),'Busy secret issuance must remain visible');
 await wait("document.querySelector('#one-time-client-secret')");
 const firstSecret=await evaluate("document.querySelector('#one-time-client-secret').textContent");
 await click('Copy Secret');await wait("document.querySelector('#client-secret-issue').innerText.includes('Copied.')");
 assert(!await evaluate(`location.href.includes(${JSON.stringify(firstSecret)}) || Object.values(localStorage).concat(Object.values(sessionStorage)).some(value=>value.includes(${JSON.stringify(firstSecret)}))`),'Secret must never reach browser storage or URL');
 assert.equal(requests.filter(value=>value.method==='POST'&&value.path===`${base}/clients/${clientId}/secrets`).length,2,'One refused for the old sign-in and one issued');
 await click('I saved the secret');await wait("!document.querySelector('#client-secret-issue').open && !document.querySelector('#one-time-client-secret')");
 await wait("document.querySelector('#credential-heading ~ div li time')");
 assert(await evaluate("[...document.querySelectorAll('#credential-heading ~ div li time')].every(e=>e.textContent==='Oct 5, 2026 · 07:04 UTC' && e.title==='2026-10-05T07:04:00.000Z')"),'Credential creation metadata must display exact UTC times');
 assert(await evaluate("!!document.querySelector('#credential-heading ~ div li button[aria-label=\"Copy credential ID\"][title=\"Copy credential ID\"]')"),'Credential identifiers must expose labelled compact copy controls');
 await click('Rotate Secret');await click('Confirm Issuance');await wait("document.querySelector('#one-time-client-secret')");
 assert.notEqual(await evaluate("document.querySelector('#one-time-client-secret').textContent"),firstSecret);
 await call('Input.dispatchKeyEvent',{type:'keyDown',key:'Escape',code:'Escape',windowsVirtualKeyCode:27});await call('Input.dispatchKeyEvent',{type:'keyUp',key:'Escape',code:'Escape',windowsVirtualKeyCode:27});
 await wait("!document.querySelector('#client-secret-issue').open && !document.querySelector('#one-time-client-secret')");
 assert.equal(secrets.length,2);assert(secrets[0].expires_at);
 // The credential list reloads after the dialog closes, so the button can be briefly absent.
 await wait("[...document.querySelectorAll('button')].some(e=>e.textContent==='Rotate Secret')");
 assert(await evaluate("[...document.querySelectorAll('button')].find(e=>e.textContent==='Rotate Secret').disabled"),'Overlap must disable another rotation');
 await click('Revoke Secret');await click('Confirm Revocation');await wait("!document.querySelector('#client-secret-revoke').open && !document.body.innerText.includes('Retiring')");
 assert.equal(secrets.length,1);
 loseNextSecretResponse=true;await click('Rotate Secret');await click('Confirm Issuance');
 await wait("document.querySelector('#credential-error').innerText.includes('created but not received')");
 const afterLost=requests.filter(value=>value.method==='POST'&&value.path.endsWith('/secrets/rotate')).length;
 await delay(300);assert.equal(requests.filter(value=>value.method==='POST'&&value.path.endsWith('/secrets/rotate')).length,afterLost,'Ambiguous failures must not automatically retry');
 await click('Close dialog');await wait("!document.querySelector('#client-secret-issue').open");
 const retiringDeadline=secrets.find(value=>value.expires_at).expires_at;
 await evaluate("(()=>{const row=[...document.querySelectorAll('#credential-heading ~ div li')].find(e=>e.querySelector('p').textContent==='Current');[...row.querySelectorAll('button')].find(e=>e.textContent.trim()==='Revoke Secret').click();})()");
 await click('Confirm Revocation');await wait("!document.querySelector('#client-secret-revoke').open && [...document.querySelectorAll('button')].some(e=>e.textContent==='Create Secret')");
 await click('Create Secret');await click('Confirm Issuance');await wait("document.querySelector('#one-time-client-secret')");
 assert.equal(secrets.find(value=>value.expires_at).expires_at,retiringDeadline,'Recovery must preserve the original overlap deadline');
 const recoveredSecret=await evaluate("document.querySelector('#one-time-client-secret').textContent");
 await leaveAndReturn();await wait("!document.querySelector('#client-secret-issue').open");
 assert(!await evaluate(`document.documentElement.innerHTML.includes(${JSON.stringify(recoveredSecret)})`),'Back from another site must not show the secret again');
 await goto(`${route}/scopes`);await wait("document.body.innerText.includes('OAuth Scopes')");
 assert(!await evaluate(`document.body.innerText.includes(${JSON.stringify(recoveredSecret)})`),'Navigation must destroy plaintext disclosure');
 await goto(`${route}/clients/${clientId}`);await wait("document.body.innerText.includes('Client secrets')");
 assert(!await evaluate("document.querySelector('#one-time-client-secret')"),'Metadata reload must never reveal a secret');
 await click('Revoke Secret');await click('Confirm Revocation');await wait("!document.querySelector('#client-secret-revoke').open && !document.body.innerText.includes('Retiring')");
 mutationForbidden=true;await click('Rotate Secret');await click('Confirm Issuance');await wait("document.querySelector('#credential-error').innerText.includes('may not manage it')");
 assert.equal(secrets.length,1);mutationForbidden=false;await click('Close dialog');
 // Enrollment must preserve one-time recovery codes until the user acknowledges them.
 sessionKind='mfa_bootstrap';
 await goto('/login?oauth_request=55555555-5555-4555-8555-555555555555&oauth_expires='+(Date.now()+600000));
 await wait("document.querySelector('main input[type=email]')");
 await goto('/console/mfa/setup');await wait("document.body.innerText.includes('Verify and Enable')");
 const beforeEnrollmentResume=requests.filter(value=>value.path==='/authorize/resume').length;
 await evaluate("(()=>{const input=document.querySelector('input[type=text]');input.value='123456';input.dispatchEvent(new Event('input',{bubbles:true}));})()");
 await click('Verify and Enable');
 await wait("document.body.innerText.includes('TEST-RECOVERY-CODE')");
 assert.equal(requests.filter(value=>value.path==='/authorize/resume').length,beforeEnrollmentResume);
 await evaluate("[...document.querySelectorAll('button')].find(e=>e.textContent.startsWith(\"I've saved my codes\")).click()");
 await wait("document.body.innerText.includes('Authorization resume reached')");
 // Expired locators must never survive login initialization.
 sessionKind='mfa_challenge';
 await goto('/login?oauth_request=33333333-3333-4333-8333-333333333333&oauth_expires=1');
 await wait("document.querySelector('main input[type=email]')");
 assert.equal(await evaluate("sessionStorage.getItem('permesi_oauth_request')"),null,'Expired authorization locator must be discarded');
 assert(await evaluate("document.body.innerText.includes('The authorization request expired.')"));
 // Only the opaque handle survives the existing restricted-session/MFA routes.
 const authorizationHandle='33333333-3333-4333-8333-333333333333';
 sessionKind='mfa_challenge';
 await goto('/login?oauth_request='+authorizationHandle+'&oauth_expires='+(Date.now()+600000));
 await wait("document.querySelector('main input[type=email]')");
 assert.equal(await evaluate("sessionStorage.getItem('permesi_oauth_request')"),authorizationHandle);
 assert.equal(await evaluate("location.pathname"),'/login');
 const beforeChallenge=requests.filter(value=>value.path==='/authorize/resume').length;
 await goto('/console/mfa/challenge');
 await wait("location.pathname==='/console/mfa/challenge' && document.body.innerText.includes('Two-factor check')");
 assert.equal(await evaluate("sessionStorage.getItem('permesi_oauth_request')"),authorizationHandle);
 await evaluate("sessionStorage.setItem('permesi_oauth_expires','1')");
 await goto('/console/mfa/challenge');await wait("document.body.innerText.includes('Two-factor check')");
 assert.equal(await evaluate("sessionStorage.getItem('permesi_oauth_request')"),authorizationHandle,'MFA reload must retain the locator for server-side expiry handling');
 await evaluate("(()=>{const input=document.querySelector('input[type=text]');input.value='123456';input.dispatchEvent(new Event('input',{bubbles:true}));})()");
 await click('Verify');
 await wait("document.body.innerText.includes('Authorization resume reached')");
 assert.equal(requests.filter(value=>value.path==='/authorize/resume')[beforeChallenge].request_id,authorizationHandle);
 assert.equal(await evaluate("sessionStorage.getItem('permesi_oauth_request')"),null);
 // Recovery authentication must finish re-enrollment before returning to the client.
 sessionKind='mfa_challenge';
 await goto('/login?oauth_request='+authorizationHandle+'&oauth_expires='+(Date.now()+600000));
 await wait("document.querySelector('main input[type=email]')");
 await goto('/console/mfa/challenge');await wait("document.body.innerText.includes('Two-factor check')");
 const beforeRecovery=requests.filter(value=>value.path==='/authorize/resume').length;
 await click('Use a recovery code');
 await evaluate("(()=>{const input=document.querySelector('input[type=text]');input.value='TEST-RECOVERY';input.dispatchEvent(new Event('input',{bubbles:true}));})()");
 await click('Verify');await wait("document.body.innerText.includes('Verify and Enable')");
 assert.equal(requests.filter(value=>value.path==='/authorize/resume').length,beforeRecovery);
 await evaluate("(()=>{const input=document.querySelector('input[type=text]');input.value='123456';input.dispatchEvent(new Event('input',{bubbles:true}));})()");
 await click('Verify and Enable');await wait("document.body.innerText.includes('TEST-RECOVERY-CODE')");
 assert.equal(requests.filter(value=>value.path==='/authorize/resume').length,beforeRecovery);
 await click("I've saved my codes - Continue");await wait("document.body.innerText.includes('Authorization resume reached')");
 assert.equal(requests.filter(value=>value.path==='/authorize/resume').length,beforeRecovery+1);
 // Locked authenticator codes leave the other factors usable, however long the lock is.
 sessionKind='mfa_challenge';lockTotpCodes=true;
 await goto('/console/mfa/challenge');await wait("document.body.innerText.includes('Use security key')");
 await evaluate("(()=>{const input=document.querySelector('input[type=text]');input.value='123456';input.dispatchEvent(new Event('input',{bubbles:true}));})()");
 await click('Verify');await wait("/Try again in\\s+2[34]:\\d\\d:\\d\\d/.test(document.body.innerText)");
 const usable=text=>evaluate(`[...document.querySelectorAll('button')].some(button=>button.textContent.trim()==='${text}'&&!button.disabled)`);
 assert(!await usable('Verify'),'A locked code cannot be sent');
 assert(await usable('Use security key'),'The security key still works');
 assert(await evaluate("document.body.innerText.includes('You can still use a recovery code.')"));
 await click('Use a recovery code');await wait("!document.body.innerText.includes('Try again in')");
 assert(await usable('Verify'),'A recovery code still works');lockTotpCodes=false;
 // Terminal server lockout removes proof controls and gives an explicit restart path.
  sessionKind='mfa_challenge';exhaustMfaChallenge=false;
 await goto('/console/mfa/challenge');await wait("document.body.innerText.includes('Two-factor check')");
  exhaustMfaChallenge=true;
 await evaluate("(()=>{const input=document.querySelector('input[type=text]');input.value='123456';input.dispatchEvent(new Event('input',{bubbles:true}));})()");
 await click('Verify');await wait("document.body.innerText.includes('This MFA challenge has reached its attempt limit')");
 assert(!await evaluate("[...document.querySelectorAll('button')].some(button=>button.textContent.trim()==='Verify')"));
 assert(await evaluate("[...document.querySelectorAll('button')].some(button=>button.textContent.trim()==='Sign in again')"));
 await click('Sign in again');await wait("location.pathname==='/login'");
 assert(requests.some(value=>value.path==='/v1/auth/logout'&&value.method==='POST'));
  sessionKind='mfa_challenge';
  await goto('/console/mfa/challenge');await wait("location.pathname==='/login'");
 exhaustMfaChallenge=false;
 // Leaving login/MFA abandons the handle; normal console sessions do not resume it.
 sessionKind='mfa_challenge';
 await goto('/login?oauth_request='+authorizationHandle+'&oauth_expires='+(Date.now()+600000));
 await wait("document.querySelector('main input[type=email]')");
 const beforeAbandon=requests.filter(value=>value.path==='/authorize/resume').length;
 sessionKind='full';
 await goto('/account');await wait("location.pathname==='/account' && document.querySelector('main h1')");
 assert.equal(await evaluate("sessionStorage.getItem('permesi_oauth_request')"),null);
 assert.equal(requests.filter(value=>value.path==='/authorize/resume').length,beforeAbandon);
 const beforeInvalid=requests.filter(value=>value.path==='/authorize/resume').length;
 await goto('/login?oauth_request='+encodeURIComponent('https://attacker.test/?scope=jobs:write'));
 await wait("document.body.innerText.includes('Already Signed In')");
 assert.equal(await evaluate("sessionStorage.getItem('permesi_oauth_request')"),null);
 assert.equal(requests.filter(value=>value.path==='/authorize/resume').length,beforeInvalid);
 // Deleting an application takes its exact name; a failed attempt keeps the dialog and the draft.
 sessionKind='full';
 await goto(route);await wait("document.querySelector('#danger-title')");
 await click('Delete application');await wait("document.querySelector('#delete-application').open && document.querySelector('#delete-application button[type=submit]').disabled");
 await fill('delete-application-confirmation','Crono-wrong');assert(await evaluate("document.querySelector('#delete-application button[type=submit]').disabled"));
 await fill('delete-application-confirmation','Crono');denyNextDelete=true;await click('Delete application');
 await evaluate("document.querySelector('#delete-application').close()");await delay(100);assert(await evaluate("document.querySelector('#delete-application').open"),'Pending deletion must resist dismissal');
 await wait("document.querySelector('#delete-application-error').innerText.trim().length>0");
 assert.equal(await evaluate("document.querySelector('#delete-application-confirmation').value"),'Crono');assert(application,'A failure must leave the application');
 // An old sign-in asks for the password and deletes nothing on its own.
 requireRecentApplicationAuthentication=true;await click('Delete application');await wait("document.querySelector('#delete-reauth').open && !document.querySelector('#delete-application').open");
 await fill('delete-reauth-password','discarded-draft');await click('Cancel');await wait("!document.querySelector('#delete-reauth').open");
 assert.equal(await evaluate("document.querySelector('#delete-reauth-password').value"),'','Cancel clears the password');
 requireRecentApplicationAuthentication=false;assert(application);
 await call('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:false});await call('Emulation.setEmulatedMedia',{features:[{name:'prefers-color-scheme',value:'dark'}]});
 await click('Delete application');assert(await evaluate('document.documentElement.scrollWidth <= 390'));await fill('delete-application-confirmation','Crono');await click('Delete application');
 await wait("location.pathname==='/console/applications' && document.body.innerText.includes('No applications yet')");assert.equal(application,null);
 // A deleted application is reported once, without controls.
 await goto(route);await wait("document.querySelector('main [role=alert]')?.innerText.includes('may not manage it')");
 assert(!await evaluate("document.querySelector('#danger-title')"));
 await call('Emulation.setDeviceMetricsOverride',{width:1280,height:950,deviceScaleFactor:1,mobile:false});
 sessionIsOperator=true;await goto('/console/admin/claim');await wait("document.querySelector('input[placeholder=\"s.xxxxx\"]')");
 const stepUp=async()=>{await wait("document.querySelector('input[placeholder=\"s.xxxxx\"]')");await evaluate("(()=>{const input=document.querySelector('input[placeholder=\"s.xxxxx\"]');input.value='fixture-step-up';input.dispatchEvent(new Event('input',{bubbles:true}));})()");await click('Elevate');await wait("location.pathname==='/console/admin'");};
 const overview=async()=>{await click('Admin Overview');await wait("document.body.innerText.includes('Connections of this replica')");};
 const reelevate=async()=>{await click('Elevate Session');await stepUp();await overview();};
 await checkMonitor({goto,wait,click,evaluate,requests,reads:monitorReads,screenshots,reelevate,open:async()=>{await stepUp();await overview();}});
 await checkRegistrationCard({wait,click,evaluate,requests,screenshots,reelevate});
 assert.deepEqual(exceptions,[],'No dashboard step crashes the page');
 assert(infraAuthorization.length>=5&&infraAuthorization.every(value=>value===null),'Infrastructure status is authorized by the session cookie, never a bearer credential');
 // Both explicit sign-out and loss of the server session clear the live values.
 const leftDashboard=async()=>{
  await wait("location.pathname==='/'");
  assert(!await evaluate("document.querySelector('#genesis, #admin-database, #admin-openbao, #admin-platform')"));
  const endedReads=infraAuthorization.length;
  await delay(300);
  assert.equal(infraAuthorization.length,endedReads,'No more status reads after the session ends');
  assert.deepEqual(exceptions,[],'Leaving the dashboard does not crash the page');
 };
 await click('Sign Out');await leftDashboard();assert.equal(sessionKind,'none');
 sessionKind='full';await goto('/console/admin');
 await wait("document.querySelector('#admin-settings-notice') && document.querySelector('#admin-database')?.innerText.includes('1.00 KiB')");
 infraStatus=401;sessionKind='none';await click('Refresh system status');await leftDashboard();
 // Checked last, because it ends the session: deleting one's own account needs the exact address, a recent password and a second confirmation.
 sessionKind='full';accountDeletion=['last_operator','reauthentication_required'];
 const deletions=()=>requests.filter(r=>r.path==='/v1/me'&&r.method==='DELETE').length;
 // A build without the settings of its instance names what is missing and asks no server.
 // The page before it may still have a request under way, so it is left first.
 await goto('/favicon.svg');await delay(100);
 hasConfig=false;const before=requests.length;await goto('/login');
 await wait("document.querySelector('main [role=alert]')?.innerText.includes('token_base_url, client_id, opaque_server_id')");
 assert.equal(requests.length,before,'An unconfigured site must not contact a server');hasConfig=true;
 await goto('/account/privacy');await wait("document.querySelector('#delete-account-heading')");
 await call('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:false});
 await click('Delete account');await wait("document.querySelector('#delete-account').open && document.querySelector('#delete-account button[type=submit]').disabled");
 await fill('delete-account-confirmation','someone@example.test');assert(await evaluate("document.querySelector('#delete-account button[type=submit]').disabled"));
 await fill('delete-account-confirmation','ui@example.test');assert(await evaluate('document.documentElement.scrollWidth <= 390'));
 {const shot=await call('Page.captureScreenshot',{format:'png'});workspace.writeScreenshot('permesi-delete-account-mobile.png',Buffer.from(shot.data,'base64'));}
 const confirmDeletion=()=>evaluate("document.querySelector('#delete-account button[type=submit]').click()");
 await confirmDeletion();await wait("document.querySelector('#delete-account-error').innerText.includes('last platform operator')");
 await confirmDeletion();await wait("document.querySelector('#delete-account-reauth').open && !document.querySelector('#delete-account').open");
 await click('Cancel');await wait("!document.querySelector('#delete-account-reauth').open");assert.equal(deletions(),2,'Nothing is repeated on its own');
 await call('Emulation.setDeviceMetricsOverride',{width:1280,height:950,deviceScaleFactor:1,mobile:false});
 await evaluate("document.querySelector('#delete-account-heading').scrollIntoView()");
 {const shot=await call('Page.captureScreenshot',{format:'png'});workspace.writeScreenshot('permesi-delete-account-desktop.png',Buffer.from(shot.data,'base64'));}
 await click('Delete account');await fill('delete-account-confirmation','ui@example.test');await confirmDeletion();
 await wait("location.pathname==='/' && document.querySelector('main a[href=\"/signup\"]')");assert.equal(deletions(),3);
 // Verify landing page visual hierarchy and restrained brand mark usage across desktop, dark mode, and mobile.
 await wait("document.body.innerText.includes('One door to your apps.')");
 assert(await evaluate("document.querySelector('main').innerText.replaceAll('\\u00a0',' ').includes('Sign in to your apps with one Permesi account.')"),'Landing page must say in plain words what an account is for');
 assert(!await evaluate("document.querySelector('main').innerText.includes('Permesi —')"),'Landing tagline must omit the redundant Permesi prefix');
 assert(await evaluate("Boolean(document.querySelector('header svg path[d*=\"M13 4.562v16.157\"]'))"),'Landing header must preserve canonical open-door brand mark');
 assert.equal(await evaluate("document.querySelectorAll('main svg path[d*=\"M13 4.562v16.157\"]').length"),1,'Landing main content must render only the hero brand mark (not inside action buttons)');
 {
  const buttons=await evaluate("[...document.querySelectorAll('main a[href=\"/login\"], main a[href=\"/signup\"]')].map(a=>({href:a.getAttribute('href'),label:a.textContent.trim(),lucide:Boolean(a.querySelector('svg.lucide')),brand:Boolean(a.querySelector('svg path[d*=\"M13 4.562v16.157\"]'))}))");
  assert.deepEqual(buttons,[
   {href:'/login',label:'Sign in',lucide:true,brand:false},
   {href:'/signup',label:'Create account',lucide:true,brand:false},
  ],'Landing CTAs must use Sign in + Create account with semantic Lucide icons and no brand mark');
 }
 {
  await call('Emulation.setEmulatedMedia',{features:[{name:'prefers-color-scheme',value:'light'}]});await delay(100);
  const shot=await call('Page.captureScreenshot',{format:'png',captureBeyondViewport:true});
  workspace.writeScreenshot('permesi-landing-light-desktop.png',Buffer.from(shot.data,'base64'));
  await call('Emulation.setEmulatedMedia',{features:[{name:'prefers-color-scheme',value:'dark'}]});await delay(100);
  const darkShot=await call('Page.captureScreenshot',{format:'png',captureBeyondViewport:true});
  workspace.writeScreenshot('permesi-landing-dark-desktop.png',Buffer.from(darkShot.data,'base64'));
  await call('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:false});await delay(100);
  assert(await evaluate('document.documentElement.scrollWidth <= 390 && document.querySelector("main").scrollWidth <= document.querySelector("main").clientWidth'),'Landing page and its main container must fit 390px mobile viewport without horizontal overflow');
  const mobileShot=await call('Page.captureScreenshot',{format:'png',captureBeyondViewport:true});
  workspace.writeScreenshot('permesi-landing-dark-mobile.png',Buffer.from(mobileShot.data,'base64'));
  await call('Emulation.setDeviceMetricsOverride',{width:1280,height:950,deviceScaleFactor:1,mobile:false});
  await call('Emulation.setEmulatedMedia',{features:[]});
 }
 // Authentication pages keep a single brand mark in the navbar and do not duplicate it inside the form card.
 await goto('/login');await wait("document.querySelector('h1')?.textContent.trim()==='Sign in'");
 assert.equal(await evaluate("document.querySelectorAll('main svg path[d*=\"M13 4.562v16.157\"]').length"),0,'Login form card must not repeat the navbar brand mark');
 {
  const shot=await call('Page.captureScreenshot',{format:'png',captureBeyondViewport:true});
  workspace.writeScreenshot('permesi-login-desktop.png',Buffer.from(shot.data,'base64'));
 }
 await goto('/signup');await wait("document.querySelector('h1')?.textContent.trim()==='Create account'");
 assert.equal(await evaluate("document.querySelectorAll('main svg path[d*=\"M13 4.562v16.157\"]').length"),0,'Create account form card must not repeat the navbar brand mark');
 {
  const shot=await call('Page.captureScreenshot',{format:'png',captureBeyondViewport:true});
  workspace.writeScreenshot('permesi-signup-desktop.png',Buffer.from(shot.data,'base64'));
 }
 await checkSignupSettings({goto,wait,evaluate,screenshots,settingsStatus:value=>{passwordResetEnabled=value;}});
 // A page only offers what it could check, and checks again on request.
 passwordResetEnabled=503;
 await goto('/forgot-password');await wait("document.querySelector('#forgot-password')?.dataset.state==='unknown'");
 assert.equal(await evaluate("document.querySelector('#forgot-password form')"),null,'A failed check must not offer a form that may do nothing');
 passwordResetEnabled=false;await click('Try again');await wait("document.querySelector('#forgot-password')?.dataset.state==='unavailable'");
 // Password reset is offered unless the server says it is off.
 const resetLink="[...document.querySelectorAll('a')].some(e=>e.getAttribute('href')==='/forgot-password')";
 for(const offered of [null,true,false]) {
  passwordResetEnabled=offered;
  const asked=requests.filter(value=>value.path==='/v1/auth/settings').length;
  await goto(`/login?reset=${offered}`);await wait(`location.search==='?reset=${offered}' && document.querySelector('h1')?.textContent.trim()==='Sign in'`);
  await click('Use password instead');await wait("document.querySelector('#password')");
  if(offered===false){for(let i=0;i<40&&requests.filter(value=>value.path==='/v1/auth/settings').length===asked;i++)await delay(50);await delay(300);}
  else await wait(resetLink);
  assert.equal(requests.filter(value=>value.path==='/v1/auth/settings').length,asked+1);
  assert.equal(await evaluate(resetLink),offered!==false,`Sign-in link with reset ${offered}`);
  assert(await evaluate("document.querySelector('#password')!==null"),'Sign-in never depends on the setting');
  await goto('/forgot-password');
  await wait(`document.querySelector('#forgot-password')?.dataset.state===${JSON.stringify(offered===false?'unavailable':'idle')}`);
  assert.equal(await evaluate("document.querySelector('#forgot-password form')!==null"),offered!==false,`Request form with reset ${offered}`);
  assert.equal(await evaluate("document.body.innerText.includes('Password reset is not available on this server')"),offered===false);
 }
 infraStatus=200;sessionKind='full';await goto('/console/admin/claim');await stepUp();
 await click('Users');await wait("document.body.innerText.includes('profile@example.test')");
 await checkUsers({wait,click,evaluate,fill,requests,screenshots});
 await click('Next');await wait("document.body.innerText.includes('older@example.test')&&!document.body.innerText.includes('profile@example.test')");
 assert(await evaluate("[...document.querySelectorAll('nav[aria-label=\"User pages\"] button')].find(e=>e.textContent==='Next').disabled"),'The last page offers no next one');
 await click('Previous');await wait("document.body.innerText.includes('profile@example.test')");await click('profile@example.test');
 await wait("document.body.innerText.includes('Profile Information') && document.body.innerText.includes('Designation') && document.querySelector('button[aria-label=\"Copy user ID\"]')");
 await wait("[...document.querySelectorAll('dt')].some(e=>e.textContent==='Last Login') && document.querySelectorAll('time').length===3");
 await captureMetadata('user-metadata');
 lastLogin=null;loginTrackingComplete=false;await click('Refresh');await wait("document.body.innerText.includes('Not recorded')");
 assert(await evaluate("[...document.querySelectorAll('dd span.rounded')].some(e=>e.textContent==='Not recorded')"));
 loginTrackingComplete=true;await click('Refresh');await wait("document.body.innerText.includes('Never')");
 {
  // The human check: no control without a key pair or a known state, and a choice is sent once.
  const card="document.querySelector('#human-check')";const cardText=text=>`${card}?.innerText.includes(${JSON.stringify(text)})`;
  const choices=`[...${card}.querySelectorAll('button')].map(e=>e.textContent.trim()+(e.disabled?'*':''))`;
  await click('Admin Overview');await wait(cardText('Not set up'));assert.deepEqual(await evaluate(choices),[]);
  humanCheck={configured:true,provider:'proof_of_work',mode:'automatic',automatic_after:6};
  await click('Refresh system status');await wait(cardText('more than 6 of these requests'));assert(await evaluate(cardText('In use: Puzzle in the browser')));
  assert.deepEqual(await evaluate(choices),['Off','Automatic*','Always']);
  await evaluate(`[...${card}.querySelectorAll('button')].find(e=>e.textContent.trim()==='Always').click()`);
  await wait(cardText('Everybody is asked'));assert.deepEqual(await evaluate(choices),['Off','Automatic','Always*']);
  assert.deepEqual(humanCheckChanges,[{mode:'always'}]);
  humanCheckStatus=503;await click('Refresh system status');await wait(cardText('Unavailable'));assert.deepEqual(await evaluate(choices),[]);
  humanCheckStatus=200;
 }
 {
  // The platform-wide image switch: off asks first, on does not, and an unread state is never shown as on.
  const card="document.querySelector('#user-images')";const cardText=text=>`${card}?.innerText.includes(${JSON.stringify(text)})`;
  await click('Admin Overview');await wait(cardText('Turn off user images'));
  await click('Turn off user images');await wait("document.querySelector('#user-images-off-dialog').open");
  assert.deepEqual(userImageChanges,[],'Opening the question changes nothing');
  await click('Turn off for everyone');await wait(cardText('Turn on user images'));
  assert.deepEqual(userImageChanges,[{enabled:false}]);
  assert(!await evaluate("document.querySelector('#user-images-off-dialog').open"));
  const before=publicProfile;publicProfile={...before,state:'initialized',public_id:publicId,has_avatar:true};
  await goto('/account/public');await wait("document.body.innerText.includes('Photos are turned off on this server right now')");
  assert(await evaluate("document.querySelector('#avatar-file-input')===null&&document.querySelector('img[src*=\"/v1/me/avatar\"]')===null"),'No upload and no owner image while off');
  assert(await evaluate("[...document.querySelectorAll('button')].some(e=>e.textContent.trim()==='Remove photo')"),'Removing a kept photo still works');
  await goto('/console/admin/claim');await stepUp();await click('Admin Overview');
  await wait(cardText('Turn on user images'));await click('Turn on user images');await wait(cardText('Turn off user images'));
  assert.deepEqual(userImageChanges,[{enabled:false},{enabled:true}]);
  await goto('/account/public');await wait("document.querySelector('#avatar-file-input')!==null&&document.querySelector('img[src*=\"/v1/me/avatar\"]')!==null");
  publicProfile=before;
  userImagesStatus=503;await goto('/console/admin/claim');await stepUp();await wait(cardText('Unavailable'));
  assert.equal(await evaluate(`${card}.querySelectorAll('button[class*="border-gray-300"]').length&&[...${card}.querySelectorAll('button')].some(e=>e.textContent.includes('user images')&&e.getClientRects().length)`),false,'No control without a known state');
  userImagesStatus=200;await click('Refresh system status');await wait(cardText('Turn off user images'));
  await click('Turn off user images');await wait("document.querySelector('#user-images-off-dialog').open");userImagesStatus=403;
  await evaluate("[...document.querySelectorAll('#user-images-off-dialog button')].find(e=>e.textContent.trim()==='Turn off for everyone').click()");
  await wait("!document.querySelector('#user-images-off-dialog')?.open");await new Promise(r=>setTimeout(r,300));
  assert.deepEqual(exceptions,[],'A refused switch does not crash the page');userImagesStatus=200;
 }
 {
  // Network limits: a visitor's note is text, raising answers the request, and a refusal keeps the form open.
  const shows=(id,text)=>`document.querySelector('#${id}')?.innerText.includes(${JSON.stringify(text)})`;
  const press=async(scope,text)=>{const find=`[...document.querySelectorAll('${scope} button')].find(e=>e.textContent.trim()===${JSON.stringify(text)}&&!e.disabled&&e.getClientRects().length)`;await wait(`Boolean(${find})`);await evaluate(`${find}.click()`);};
  const type=(id,value)=>evaluate(`(()=>{const e=document.querySelector('#${id}');e.value=${JSON.stringify(value)};e.dispatchEvent(new Event('input',{bubbles:true}));})()`);
  await goto('/console/admin/claim');await stepUp();await click('Network Limits');
  await wait(shows('limit-requests','<img src=x onerror=alert(1)> 40 people'));
  assert(await evaluate("document.querySelector('#limit-requests img')===null"),'A note is never markup');
  assert(await evaluate(shows('blocked-networks','ES, AS64500'))&&await evaluate(shows('blocked-networks','Blocked 3 times in a row')));
  await captureMetadata('admin-network-limits');
  await press('#blocked-networks li:nth-child(2)','Unblock');await wait("document.querySelectorAll('#blocked-networks li:nth-child(2) button').length===2");
  await press('#limit-requests','Raise limit');await wait("document.querySelector('#raise-limit-dialog').open");
  assert.equal(await evaluate("document.querySelector('#raise-target').value"),'192.0.2.10');
  await type('raise-target','10.0.0.0/8');await type('raise-reason','Office of 40');await press('#raise-limit-dialog','Raise limit');
  await wait(shows('raise-limit-dialog','Not accepted'));
  await type('raise-target','192.0.2.0/24');await press('#raise-limit-dialog','Raise limit');
  await wait(shows('raised-limits','5 times the limit'));assert(!await evaluate("document.querySelector('#raise-limit-dialog').open"));
  await wait(shows('limit-requests','Nobody is asking'));
  await press('#raised-limits','End now');await wait(shows('raised-limits','Every network has the normal limit'));
  const raise={change:'raise',factor:5,days:30,reason:'Office of 40'};
  assert.deepEqual(networkChanges,[{change:'unblock',network:'2001:db8:1::/48',action:'signup'},{...raise,target:'10.0.0.0/8'},{...raise,target:'192.0.2.0/24'},{change:'remove',target:'192.0.2.0/24'}]);
  networkChanges.length=0;
  await press('#blocked-networks li:nth-child(1)','Ban');await wait("document.querySelector('#ban-dialog').open");
  assert.equal(await evaluate("document.querySelector('#ban-target').value"),'192.0.2.10');
  await captureMetadata('admin-network-ban');
  await type('ban-target','AS64511');await type('ban-reason','<b>Script</b>');await press('#ban-dialog','Ban network');
  await wait(shows('ban-dialog','covers your own network'));
  await type('ban-target','AS64500');await press('#ban-dialog','Ban network');
  await wait(shows('banned-networks','<b>Script</b>'));assert(!await evaluate("document.querySelector('#ban-dialog').open"));
  await press('#banned-networks','Lift ban');await wait(shows('banned-networks','No network is banned'));
  const ban={change:'ban',days:7,reason:'<b>Script</b>'};
  assert.deepEqual(networkChanges,[{...ban,target:'AS64511'},{...ban,target:'AS64500'},{change:'lift_ban',target:'AS64500'}]);
  networkLimitsStatus=403;await click('Refresh');await wait("document.body.innerText.includes('Elevation Required')");
  assert.deepEqual(exceptions,[],'A refused operator does not crash the page');networkLimitsStatus=200;
 }
 {
  // Removing one picture asks for a reason first, names the version shown, and can be lifted in two steps.
  const card="document.querySelector('#user-picture')";const shows=text=>`${card}?.innerText.includes(${JSON.stringify(text)})`;
  const press=async(scope,text)=>{await wait(`[...document.querySelectorAll('${scope} button')].some(e=>e.textContent.trim()===${JSON.stringify(text)}&&!e.disabled&&e.getClientRects().length)`);await evaluate(`[...document.querySelectorAll('${scope} button')].find(e=>e.textContent.trim()===${JSON.stringify(text)}&&e.getClientRects().length).click()`);};
  const seen=picture.avatar_version,dialog='#remove-picture-dialog';
  const open=async()=>{await goto('/console/admin/claim');await stepUp();await click('Users');await wait("document.body.innerText.includes('profile@example.test')");await click('Next');await wait("document.body.innerText.includes('older@example.test')");await click('older@example.test');};
  pictureStatus=403;await open();await wait("document.body.innerText.includes('Elevation Required')");
  assert(await evaluate(`${card}===null`),'A refused operator gets no controls');
  pictureStatus=200;await open();await wait(shows('View picture'));
  assert(await evaluate(`${card}.querySelector('img')===null`),'The picture itself is not shown unasked');
  // Refusing a change replaces the page while the card is still handling the answer.
  await press('#user-picture','Remove picture');await wait(`document.querySelector('${dialog}').open`);
  const choose=()=>evaluate(`(()=>{const s=document.querySelector('#remove-picture-reason');s.value='sexual';s.dispatchEvent(new Event('change',{bubbles:true}));document.querySelector('#remove-picture-everyone').click();})()`);
  await choose();pictureStatus=403;await press(dialog,'Remove picture');await wait("document.body.innerText.includes('Elevation Required')");
  await new Promise(r=>setTimeout(r,300));assert.deepEqual(exceptions,[],'A refused change does not crash the page');
  pictureStatus=200;await open();await wait(shows('View picture'));
  // Cancelling forgets the choices, so a broad one cannot be confirmed later by accident.
  await press('#user-picture','Remove picture');await wait(`document.querySelector('${dialog}').open`);await choose();await press(dialog,'Cancel');await wait(`!document.querySelector('${dialog}').open`);
  await press('#user-picture','Remove picture');await wait(`document.querySelector('${dialog}').open`);
  assert(await evaluate(`document.querySelector('#remove-picture-reason').value===''&&!document.querySelector('#remove-picture-everyone').checked`),'Reopening starts empty');
  assert(await evaluate(`[...document.querySelectorAll('${dialog} button')].find(e=>e.textContent.trim()==='Remove picture').disabled`),'A reason is required');
  assert.deepEqual(pictureChanges,[]);
  await choose();await press(dialog,'Remove picture');await wait(shows('Blocked for everyone'));
  assert(await evaluate(`${shows('Sexual content')}&&!${shows('View picture')}`));
  await press('#user-picture','Allow uploads again');await wait(shows('Block uploads'));
  assert(await evaluate(shows('Blocked for everyone')),'Allowing uploads leaves the picture blocked');
  await press('#user-picture','Unblock this picture');await wait(`!${shows('Blocked for everyone')}`);
  assert.deepEqual(pictureChanges,[{action:'remove',avatar_version:seen,reason:'sexual',block_image:true},{action:'allow_uploads',block_id:40},{action:'unblock_image',block_id:41}]);
  {
   // Withdrawing a username names what is shown, asks for a reason and forgets a cancelled choice.
   const has=text=>`document.querySelector('#user-username')?.innerText.includes(${JSON.stringify(text)})`,box='#withdraw-username-dialog';
   const opened=async()=>{await press('#user-username','Withdraw username');await wait(`document.querySelector('${box}').open`);};
   const fill=days=>evaluate(`(()=>{const s=document.querySelector('#withdraw-username-reason');s.value='impersonation';s.dispatchEvent(new Event('change',{bubbles:true}));const d=document.querySelector('#withdraw-username-days');d.value='${days}';d.dispatchEvent(new Event('input',{bubbles:true}));document.querySelector('#withdraw-username-reclaim').click();})()`);
   const blocked=`[...document.querySelectorAll('${box} button')].find(e=>e.textContent.trim()==='Withdraw username').disabled`;
   await wait(has('older-name'));await opened();
   assert(await evaluate(blocked),'A reason is required');
   await fill(366);await wait(blocked);await fill(16);await wait(`!${blocked}`);
   await press(box,'Cancel');await wait(`!document.querySelector('${box}').open`);await opened();
   assert(await evaluate(`document.querySelector('#withdraw-username-reason').value===''&&document.querySelector('#withdraw-username-days').value==='90'&&!document.querySelector('#withdraw-username-reclaim').checked`),'Reopening starts fresh');
   assert.deepEqual(usernameChanges,[]);
   // The profile changed meanwhile: nothing is withdrawn and the card says so.
   usernameState={...usernameState,profile_version:5};await fill(16);await press(box,'Withdraw username');await wait(has('Nothing was changed'));
   await opened();await fill(16);await press(box,'Withdraw username');await wait(has('this account may claim it again'));
   assert(await evaluate(`!document.querySelector('#user-username button')`),'Nothing left to withdraw');
   const body={username:'older-name',reason:'impersonation',hold_days:16,held_for:'previous_holder'};
   assert.deepEqual(usernameChanges,[{...body,profile_version:3},{...body,profile_version:5}]);
  }
  await click('Users');await wait("document.body.innerText.includes('profile@example.test')");await click('profile@example.test');await wait(shows('This is your own account'));
  await wait("document.querySelector('#user-username')?.innerText.includes('This is your own account')");
  assert(await evaluate("document.querySelector('#user-username button')===null"),'No controls on the own username');
  assert(await evaluate(`${card}.querySelector('button')===null`),'No controls on the own account');
  avatarUploads='blocked';avatarRemovedAt=time;const before=publicProfile;publicProfile={...before,state:'initialized',public_id:publicId,has_avatar:false};
  await goto('/account/public');await wait("document.body.innerText.includes('removed a photo of yours on')&&document.body.innerText.includes('have blocked photo uploads for this account')");
  assert(await evaluate("document.querySelector('#avatar-file-input')===null"),'No upload control while blocked');
  avatarRemovedAt=null;await goto('/account/public');await wait("document.body.innerText.includes('have blocked photo uploads for this account')");
  avatarUploads='allowed';avatarRemovedAt=time;await goto('/account/public');await wait("document.body.innerText.includes('removed a photo of yours on')&&!document.body.innerText.includes('have blocked photo uploads')");
  assert(await evaluate("document.querySelector('#avatar-file-input')!==null"));
  usernameWithdrawn='older-name';await goto('/account/public');await wait("document.body.innerText.includes('withdrew your username older-name on')");usernameWithdrawn=null;
  avatarRemovedAt=null;publicProfile=before;
 }
 // Chromium asks on unload only after real input, so these edits use the keyboard.
 const typeEdit=async()=>{await evaluate("document.querySelector('#profile-display-name').focus()");for(const type of ['keyDown','keyUp'])await call('Input.dispatchKeyEvent',{type,key:'x',code:'KeyX',text:type==='keyDown'?'x':undefined,windowsVirtualKeyCode:88});};
 const openProfile=async path=>{await goto(path);await wait(`location.pathname+location.search===${JSON.stringify(path)} && document.body.innerText.includes('Basic info')`);await click('Edit');await wait("document.querySelector('#profile-display-name')");await evaluate('window.leaveQuestions=0;window.confirm=()=>{window.leaveQuestions+=1;return true;}');};
 {
  // A link that only changes the query keeps the draft, so the reload warning stays armed.
  await openProfile('/account/profile?from=bookmark');await typeEdit();
  await evaluate("document.querySelector('aside a[href=\"/account/profile\"]').click()");await wait("location.search===''");
  assert.equal(await evaluate('window.leaveQuestions'),0,'Staying on the page discards nothing');
  await typeEdit();await call('Page.reload');await wait("window.leaveQuestions===undefined && document.body.innerText.includes('Basic info')");
  assert.equal(unloadQuestions,1,'Reloading with a draft asks');
  // Back and Forward inside the console ask too. Declining keeps the page, its address and the draft.
  const draft="document.querySelector('#profile-display-name')?.value";
  const follow=async path=>{await evaluate(`document.querySelector('aside a[href="${path}"]').click()`);await wait(`location.pathname==='${path}'`);};
  const edit=async()=>{await wait("document.body.innerText.includes('Basic info')");await click('Edit');await wait("document.querySelector('#profile-display-name')");await typeEdit();return evaluate(draft);};
  const answer=async(stay)=>evaluate(`window.leaveQuestions=0;window.confirm=()=>{window.leaveQuestions+=1;return ${!stay};}`);
  const declined=async(move,value)=>{
   await answer(true);const entries=await evaluate('history.length');await evaluate(`history.${move}()`);
   await poll('window.leaveQuestions===1',`the ${move} question`);await wait("location.pathname==='/account/profile'");await delay(200);
   assert.equal(await evaluate(draft),value,`Declining ${move} keeps the draft`);
   assert.equal(await evaluate('window.leaveQuestions'),1,`Declining ${move} asks once`);
   return await evaluate('history.length')-entries;
  };
  const accepted=async move=>{await answer(false);await evaluate(`history.${move}()`);await wait("location.pathname==='/account/public'&&!document.querySelector('#profile-display-name')");assert.equal(await evaluate('window.leaveQuestions'),1);};
  await goto('/account/public');await wait("document.querySelector('aside a[href=\"/account/profile\"]')");
  await follow('/account/profile');let typed=await edit();
  assert.equal(await declined('back',typed),0,'Returning adds no history entry');await declined('back',typed);await accepted('back');
  await follow('/account/profile');await follow('/account/public');await evaluate('history.back()');await wait("location.pathname==='/account/profile'");
  typed=await edit();assert.equal(await declined('forward',typed),0);await accepted('forward');
  // Browsers that do not expose the history position still keep the page and the draft.
  await evaluate("void Object.defineProperty(window,'navigation',{value:undefined,configurable:true})");
  await follow('/account/profile');typed=await edit();await declined('back',typed);await accepted('back');
  // Signing out asks once, even when another click happens before the server answers.
  await openProfile('/account/profile');await typeEdit();
  let release;holdLogout=new Promise(resolve=>{release=resolve;});
  const before=requests.filter(value=>value.path==='/v1/auth/logout').length;
  await click('Sign Out');await poll('window.leaveQuestions===1','the sign-out question');
  await evaluate("document.querySelector('#theme-toggle').click()");release();
  await wait("location.pathname==='/'");holdLogout=null;
  assert.equal(requests.filter(value=>value.path==='/v1/auth/logout').length,before+1);
  assert.equal(unloadQuestions,1,'An accepted sign-out is not questioned again');
 }
 {
  // Another tab signs in as somebody else: returning to this page reloads it, draft included.
  const sessionReads=()=>requests.filter(value=>value.path==='/v1/auth/session').length;
  const returnToTab=async name=>{await delay(600);const reads=sessionReads();await evaluate(`${name==='focus'?'window':'document'}.dispatchEvent(new Event('${name}',{bubbles:true}))`);for(let i=0;i<60&&sessionReads()===reads;i++)await delay(50);assert(sessionReads()>reads,`Returning by ${name} asks who is signed in`);};
  const draft="document.querySelector('#profile-display-name')";
  const original=()=>evaluate('window.originalPage===true');
  for(const name of ['visibilitychange','focus']) {
   sessionUser=null;sessionKind='full';
   await openProfile('/account/profile');await wait("document.querySelector('header').innerText.includes('ui@example.test')");
   await typeEdit();await wait("document.body.innerText.includes('Unsaved changes')");await evaluate('window.originalPage=true');
   await returnToTab(name);await delay(300);assert(await original(),'The same account keeps the page and its draft');
   sessionKind='none';await returnToTab(name);await delay(300);assert(await original(),'A missing session alone does not reload');
   sessionKind='full';sessionUser={id:publicId,email:'second@example.test'};
   const asked=unloadQuestions;
   await returnToTab(name);await wait("!window.originalPage&&document.querySelector('header').innerText.includes('second@example.test')&&document.body.innerText.includes('Basic info')");
   assert.equal(unloadQuestions,asked,'A draft of the previous account is not offered back');
   assert(await evaluate(`!${draft}&&!document.body.innerText.includes('Unsaved changes')`),'The draft is gone');
   assert.equal(await evaluate('location.pathname'),'/account/profile');
  }
  sessionUser=null;
 }
 {
  // From here the app itself has to remember that somebody is signed in.
  await call('Page.removeScriptToEvaluateOnNewDocument',{identifier:presetMarker.identifier});
  const marker=()=>evaluate("localStorage.getItem('permesi_logged_in')");
  sessionKind='mfa_challenge';await goto('/console/mfa/challenge');await wait("document.body.innerText.includes('Two-factor check')");
  await evaluate("localStorage.removeItem('permesi_logged_in')");
  await fill('mfa_code','123');await click('Use a recovery code');
  await wait("document.querySelector('#mfa_code').value===''&&document.querySelector('label[for=mfa_code]').innerText==='Recovery code'");
  await fill('mfa_code','TEST-RECOVERY');await click('Verify');await wait("location.pathname==='/console/mfa/setup'&&document.querySelector('#mfa_setup_code')");
  assert.equal(await marker(),'true','A limited session is remembered too');
  await goto('/console/mfa/setup');await wait("document.querySelector('#mfa_setup_code')");
  // The one-time codes appear even when the next request fails, and stay until the session is known.
  sessionDown=true;await fill('mfa_setup_code','123456');await click('Verify and Enable');
  await wait("document.body.innerText.includes('TEST-RECOVERY-CODE')");
  await click("I've saved my codes - Continue");await wait("[...document.querySelectorAll('main [role=alert]')].some(alert=>alert.innerText.includes('503'))");
  assert(await evaluate("document.body.innerText.includes('TEST-RECOVERY-CODE')"),'The codes stay visible after a failed request');
  sessionDown=false;await click("I've saved my codes - Continue");await wait("location.pathname==='/account'");
  // An outage is not a missing page.
  sessionDown=true;await goto('/account');await wait(`document.body.innerText.includes("We can't reach the server")`);
  assert(!await evaluate("document.body.innerText.includes('Page not found')"));
  sessionDown=false;await click('Try again');await wait("document.querySelector('header').innerText.includes('ui@example.test')");
  // Ten minutes after the sign-in, adding a factor asks for the password instead of ending there.
  factorsStale=true;
  const asks=id=>wait(`document.querySelector('#${id}-password')?.offsetParent&&document.body.innerText.includes('Verify your password')`);
  await goto('/console/mfa/setup');await click('Continue');await asks('mfa-setup-reauth');
  await goto('/account/security');await wait("document.body.innerText.includes('Use a passkey to sign in without a password.')");
  await delay(300);assert(!await evaluate("document.querySelector('#passkey-reauth-password')?.offsetParent"),'Opening the page asks for nothing');
  await click('Create passkey');await asks('passkey-reauth');
  await goto('/account/security');await wait("document.querySelector('[aria-label=\"Remove security key\"]')");
  await click('Add');await fill('key_label','Spare key');await click('Register hardware key');await asks('security-key-reauth');
  await goto('/console/admin/claim');await stepUp();await click('Users');await wait("document.body.innerText.includes('profile@example.test')");
  await click('Next');await click('older@example.test');await wait("document.querySelector('#user-platform-role')");
  const chooseRole=()=>evaluate("(()=>{const e=document.querySelector('#user-platform-role');e.value='admin';e.dispatchEvent(new Event('input',{bubbles:true}));e.dispatchEvent(new Event('change',{bubbles:true}));})()");
  await chooseRole();await click('Update Role');await asks('role-reauth');
  // The person is loaded again after the change, and the message stays.
  await click('Cancel');factorsStale=false;await click('Update Role');await wait("document.body.innerText.includes('Platform role updated.')");
  await delay(400);assert(await evaluate("document.body.innerText.includes('Platform role updated.')"),'The confirmation stays');
  await checkSignOutPerson({wait,click,requests,screenshots,person:publicId});
  factorsStale=false;
  // Only an older server is announced: no version, or a lower one. A newer or silent one is not.
  const current=/^\[workspace\.package\][^[]*?^version = "([^"]+)"/ms.exec(fs.readFileSync(path.join(webRoot,'../../Cargo.toml'),'utf8'))[1];
  const outdated="document.querySelector('main').innerText.includes('The server runs an older version than this page')";
  const answer=version=>({commit:'fixture',status:'ok',...(version?{version}:{})});
  for(const [reply,warns] of [[[200,answer(null)],true],[[200,answer('0.0.1')],true],[[200,answer(current)],false],[[200,answer('999.0.0')],false],[[503,answer(null)],false]]){
   health=reply;await goto('/health');
   await wait(reply[0]===200?"document.body.innerText.includes('Backend Version')":"document.body.innerText.includes('System Unreachable')");
   if(warns)await wait(outdated);else{await delay(300);assert.equal(await evaluate(outdated),false,JSON.stringify(reply));}
  }
  health=[200,answer(null)];await goto('/account');await wait(outdated);health=null;
  // A refused password is explained, and the next form starts without the old error.
  await goto('/account/security');await wait("document.querySelector('[aria-label=\"Remove passkey\"]')");
  await evaluate("document.querySelector('[aria-label=\"Remove passkey\"]').click()");
  await fill('delete_passkey_password','wrong');await evaluate("document.querySelector('#delete_passkey_password').closest('form').requestSubmit()");
  await wait("document.body.innerText.includes('That password is not correct, or your session has expired.')");
  await evaluate("document.querySelector('[aria-label=\"Remove passkey\"]').click()");
  await wait("!document.body.innerText.includes('That password is not correct')");
  // The answer that nobody is signed in may arrive late. It must not take away what somebody typed.
  for(const [page,fields] of [['/login',['email','password']],['/signup',['email','password','confirm_password']]]){
   let answer;holdSession=new Promise(resolve=>{answer=resolve;});sessionKind='none';
   await goto(page);if(page==='/login')await click('Use password instead');
   for(const field of fields)await fill(field,`${field}@example.test`);
   answer();holdSession=null;await delay(400);
   for(const field of fields)assert.equal(await evaluate(`document.getElementById('${field}')?.value`),`${field}@example.test`,`${page} lost ${field}`);
  }
  sessionKind='full';await evaluate("localStorage.setItem('permesi_logged_in','true')");
  await goto('/account');await wait("document.querySelector('header').innerText.includes('ui@example.test')");
  // Signing out that failed must not look like it worked.
  logoutDown=true;await click('Sign Out');await wait("document.querySelector('header [role=alert]')?.innerText.includes('You are still signed in')");
  assert.equal(await evaluate('location.pathname'),'/account');assert.equal(await marker(),'true');
  // A security key alone needs recovery codes just as much as an app does.
  totpEnabled=false;recoveryCodesLeft=0;await goto('/account/security');await wait("document.body.innerText.includes('You have none. Create them now')");
  await click('Create');await wait("document.querySelector('#recovery_password').closest('form').innerText.includes('Create codes')");
  logoutDown=false;await click('Sign Out');await wait("location.pathname==='/'");assert.equal(await marker(),null);
 }
 assert.deepEqual(exceptions,[]);
 assert.deepEqual(fixtureFailures,[]);
 assert.deepEqual([...admittedFor].sort(),['account','login'],'Steps that sent an admission token');
 console.log('Browser smoke passed: composed security settings, five rejected OPAQUE mutation proofs with unchanged factors, keyboard authenticator controls, connected-app consent display/revocation, Lucide SVG icons with visible scope labels, keyboard/focus, dark/mobile checks, operator-only application pages, application creation with a required access answer and one-time values, people rules and exceptions, pausing, typed application deletion with recent-auth feedback, paging, empty states, client creation, public ID/copy, exact redirect bytes, rejected drafts, scope assignment/system immutability, name edits, lifecycle, typed deletion, role rejection, fixed 390px layout, dark mode, busy Escape/forced-close protection, queued-close reopening, independent navigation/icon states, disabled cursor, unchanged redirect save, resource/action composition and grouped assignment, opaque authorization login/MFA resume, enrollment recovery-code acknowledgement, malicious return-handle rejection, confidential one-time disclosure/copy/clearing, overlap rotation, revocation, response-loss recovery, and credential role rejection, no JS exceptions.');
 console.log('Browser screenshots: '+workspace.directory);
} finally {socket?.close();browser.kill('SIGTERM');await delay(500);server.close();fs.rmSync(profile,{recursive:true,force:true});}
