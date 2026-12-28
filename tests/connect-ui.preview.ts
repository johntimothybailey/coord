/** Loopback-only UI fixture. No real authenticator, identity or backend. */
import { createServer } from "node:http";
import { connectHtml, connectCss, connectFaviconSvg } from "../convex/connectPage.js";
import { connectJs } from "../convex/connectAssets.generated.js";
const fixture = `"use strict";
const originalFetch=window.fetch.bind(window), token={accessToken:"fixture.access.signature",refreshToken:"fixture-only-refresh",refreshTokenExpiresAt:Date.now()+3600000,userId:"fixture-public-user"};
let active=false,state="pending",failNext=false,statusRefused=false;const revokedIds=new Set(),activatedIds=new Set();
// Two pages per section, served through connect:linkPage / connect:connectionPage, so the
// independent Show more controls, the non-selectable link card and the expired-but-unrevoked
// record (which still offers Disconnect, because Coord's cap removes no host grant) are all
// visible. connect:identity serves no page and no cursor: it returns only the user ID plus a
// bounded non-failing list and a "more" boolean. Fixture data only; no authority.
// FIXTURE ONLY rehearsal switches make all three post-disconnect messages reachable:
// default (two pages) reports the live-cursor message naming Show more connections;
// ?fixture-connections=single collapses the listing to one page and reports the complete-set
// message; ?fixture-fail=connections fails the next connection page read exactly once after a
// disconnect, so the separate "could not be refreshed" message and Reload connections appear
// and the following reload recovers; ?fixture-fail=status makes connect:status refuse this
// handoff from the next disconnect onward, as the backend does once the revoked row it is
// bound to stops being current, so the repaired hero and note in 4. Bind project are visible;
// ?fixture-links=none empties the link listing so the no-selectable-link warnings in the idle
// step line, in 3. Approve client login and in 4. Bind project all appear; ?fixture-fail=links
// serves link page one normally and then fails Show more project links, so the withdrawn
// project selector, the unread-listing notes in steps 3 and 4 and the unavailable (never zero)
// listing label all appear; ?fixture-review=fail makes the automatic step 4 connect:review
// refuse, so the withheld Authorize control, its error note and Retry review are visible;
// ?fixture-links=pending-pair serves two pending selectable generations and nothing
// selectable, so the never-collapsed project link listing holding both Activate this project
// link buttons appears instead of one promoted card that could name only one of them.
const params=new URLSearchParams(location.search),singlePage=params.get("fixture-connections")==="single",failReload=params.get("fixture-fail")==="connections",failStatus=params.get("fixture-fail")==="status",failLinks=params.get("fixture-fail")==="links",noLinks=params.get("fixture-links")==="none",pendingPair=params.get("fixture-links")==="pending-pair",failReview=params.get("fixture-review")==="fail";
// Step 1 has two shapes to rehearse, and the fixture account's step is what picks between
// them: the default reports a brand-new username, so Continue with passkey pauses on the
// distinct Create a new account screen and a second explicit click registers;
// ?fixture-signin=existing reports an account that already exists, so one click runs the
// whole ceremony; ?fixture-signin=refused is that same existing account with the first
// authenticator prompt refusing once as a dismissed or activation-expired prompt does, so
// the retained-challenge retry wording and its no-network second click are visible.
const existingAccount=params.get("fixture-signin")==="existing"||params.get("fixture-signin")==="refused";
let refusePromptOnce=params.get("fixture-signin")==="refused";
const page=(all,cursor)=>{const index=cursor?Number(cursor):0,complete=index>=all.length-1;return{rows:all[index]||[],complete,nextCursor:complete?null:String(index+1)};};
const pendingLink=(id,generation)=>({linkId:id,generation,backendId:"fixture-backend",projectId:"fixture-project",sourceCredentialId:"fixture-agent",scopes:["coord:read"],activationExpiresAt:Date.now()+600000,expiresAt:Date.now()+3600000,active:activatedIds.has(id),inForce:activatedIds.has(id),revoked:false,expired:false,reason:null,selectable:true});
const linkPages=()=>noLinks?[[]]:pendingPair?[[pendingLink("fixture-pending-one",1),pendingLink("fixture-pending-two",2)]]:[[{linkId:"fixture-link",generation:2,backendId:"fixture-backend",projectId:"fixture-project",sourceCredentialId:"fixture-agent",scopes:["coord:read"],activationExpiresAt:Date.now()+600000,expiresAt:Date.now()+3600000,active,inForce:active,revoked:false,expired:false,reason:null,selectable:true}],[{linkId:"fixture-stale-link",generation:1,backendId:"fixture-backend",projectId:"fixture-project",sourceCredentialId:"fixture-agent",scopes:["coord:read"],activationExpiresAt:Date.now()-600000,expiresAt:Date.now()+3600000,active:false,inForce:false,revoked:false,expired:false,reason:"activation_expired",selectable:false}]];
const connectionRow=(id,expired)=>({connectionId:id,projectId:"fixture-project",absoluteExpiresAt:expired?Date.now()-1000:Date.now()+3600000,revoked:revokedIds.has(id),expired});
// Connection records belong to the account, not to the handoff, so they are listed as soon
// as this fixture account is signed in: that is what makes the expired-but-unrevoked record
// and its Disconnect control actually visible in the rehearsal.
const connectionPages=()=>{const rows=[connectionRow("fixture-connection",false),connectionRow("fixture-expired-connection",true)];return singlePage?[rows]:[[rows[0]],[rows[1]]];};
Object.defineProperty(window,"PublicKeyCredential",{configurable:true,value:class{}});
const credential={id:"fixture-key",rawId:new Uint8Array([1]).buffer,response:{clientDataJSON:new Uint8Array([2]).buffer,attestationObject:new Uint8Array([3]).buffer,authenticatorData:new Uint8Array([4]).buffer,signature:new Uint8Array([5]).buffer,userHandle:null,getTransports:()=>["internal"]}};
Object.defineProperty(navigator,"credentials",{configurable:true,value:{create:async()=>credential,get:async()=>{if(refusePromptOnce){refusePromptOnce=false;throw Object.assign(Error("Fixture-only refused prompt"),{name:"NotAllowedError"});}return credential;}}});
window.fetch=async(input,options)=>{if(String(input)==="/connect/config")return Response.json({siteOrigin:location.origin,backendUrl:"https://fixture-connect.convex.cloud"});if(!String(input).startsWith("https://fixture-connect.convex.cloud/api/"))return originalFetch(input,options);const request=JSON.parse(options.body),args=request.args[0];let value;
switch(request.path){case"authSignin:startSignInWithUsernamePasskey":value={success:true,step:existingAccount?"authenticate":"register",options:{challenge:"AQ",rp:{id:"localhost",name:"FIXTURE"},rpId:"localhost",user:{id:"Ag",name:"fixture",displayName:"fixture"},pubKeyCredParams:[{type:"public-key",alg:-7}],excludeCredentials:[],allowCredentials:[],userVerification:"required"}};break;case"authSignin:finishSignUpWithUsernamePasskey":case"authSignin:finishSignInWithUsernamePasskey":value={status:"complete",tokens:token};break;case"authCore:refreshSession":value={kind:"rotated",tokens:token};break;case"authCore:signOut":value=null;break;case"connect:identity":{const l=linkPages().flat(),c=connectionPages().flat();value={userId:"fixture-public-user",links:l.filter(r=>r.selectable!==false).slice(0,100).map(({selectable,...r})=>r),linksMore:l.length>100,connections:c.slice(0,100),connectionsMore:c.length>100};break;}case"connect:linkPage":{if(failLinks&&args.cursor){value={links:"fixture-unavailable",complete:true,nextCursor:null};break;}const l=page(linkPages(),args.cursor);value={links:l.rows,complete:l.complete,nextCursor:l.nextCursor};break;}case"connect:connectionPage":{if(failNext){failNext=false;value={connections:"fixture-unavailable",complete:true,nextCursor:null};break;}const c=page(connectionPages(),args.cursor);value={connections:c.rows,complete:c.complete,nextCursor:c.nextCursor};break;}case"oauthAuthority:activateLink":active=true;activatedIds.add(args.linkId);value={active};break;case"oauthAuthority:revokeConnection":revokedIds.add(args.connectionId);failNext=failReload;statusRefused=statusRefused||failStatus;value={revoked:true};break;case"connect:status":{if(statusRefused)throw Error("Fixture-only refused handoff");value={state};break;}case"connect:review":{if(failReview)throw Error("Fixture-only refused review");value={state,review:{handoffId:args.handoffId,grantId:"fixture-grant",userId:"fixture-public-user",clientId:"fixture-client",resource:"https://fixture-connect.convex.site/mcp",backendId:"fixture-backend",projectId:"fixture-project",sourceCredentialId:"fixture-agent",linkId:args.linkId,generation:args.generation,scopes:["coord:read"],absoluteExpiresAt:Date.now()+3600000},digest:"d".repeat(64)};break;}case"connect:complete":state="authorized_awaiting_host";value={state};break;case"connect:cancel":state="cancelled";value={state};break;case"mcpConsent:getAuthRequest":value={kind:"redirect",clientName:"Fixture requesting client — unverified",clientId:"fixture-client",redirectUri:"http://127.0.0.1:4567/callback",scopes:["coord:read","coord:approval-request"],status:"pending"};break;case"mcpConsent:authorize":value={redirectUrl:"http://127.0.0.1:4567/callback?code=fixture-only"};break;default:throw Error("Unexpected fixture operation");}return Response.json({status:"success",value,logLines:[]});};`;
const server = createServer((request, response) => {
  const path = new URL(request.url!, "http://127.0.0.1").pathname;
  response.setHeader("Cache-Control", "no-store");
  if (path === "/connect") { response.setHeader("Content-Type", "text/html; charset=utf-8"); response.end(connectHtml.replace('<script src="/connect/app.js" defer>', '<script src="/fixture.js"></script><script src="/connect/app.js" defer>').replace('<main id="stage">', '<main id="stage"><p role="note" style="padding:12px;border:2px solid #a65c00;border-radius:12px;color:#fcd34d">FIXTURE ONLY · fake authenticator and RPC. No account, project authority or human qualification. Fixture-only rehearsal switches: ?fixture-connections=single, ?fixture-fail=connections, ?fixture-fail=status, ?fixture-fail=links, ?fixture-review=fail, ?fixture-links=none, ?fixture-links=pending-pair, ?fixture-signin=existing for one-click sign-in, ?fixture-signin=refused for the refused-prompt retry, ?request= for the OAuth focus card, ?handoff= for the binding focus card, and neither for the pending-link focus card and the tabbed management view.</p>')); }
  else if (path === "/fixture.js" || path === "/connect/app.js") { response.setHeader("Content-Type", "text/javascript"); response.end(path === "/fixture.js" ? fixture : connectJs); }
  else if (path === "/connect/style.css") { response.setHeader("Content-Type", "text/css"); response.end(connectCss); }
  else if (path === "/connect/favicon.svg") { response.setHeader("Content-Type", "image/svg+xml; charset=utf-8"); response.end(connectFaviconSvg); }
  else { response.statusCode = 404; response.end("Fixture route unavailable"); }
});
server.listen(0, "127.0.0.1", () => {
  const address = server.address(); if (!address || typeof address === "string") return;
  const base = `http://127.0.0.1:${address.port}/connect?handoff=${"a".repeat(64)}`;
  console.log(`UI fixture only: ${base}`);
  // Each rehearsal of the three separate post-disconnect outcomes, all fixture data only.
  console.log(`UI fixture only (one connection page, complete-set disconnect message): ${base}&fixture-connections=single`);
  console.log(`UI fixture only (disconnect whose reload fails once): ${base}&fixture-fail=connections`);
  // 3. Approve client login, the repaired hero and note in 4. Bind project after disconnecting
  // this tab's own handoff, the refused automatic review and the no-selectable-link warnings
  // each need their own rehearsal entry point.
  console.log(`UI fixture only (3. Approve client login, with its hero, unverified pill and restated decision): http://127.0.0.1:${address.port}/connect?request=fixture-request`);
  console.log(`UI fixture only (disconnect this tab's own handoff connection): ${base}&fixture-fail=status`);
  console.log(`UI fixture only (no selectable project link for this account): ${base}&fixture-links=none`);
  console.log(`UI fixture only (Show more project links fails, withdrawing the project controls): ${base}&fixture-fail=links`);
  console.log(`UI fixture only (the automatic step 4 review refuses, so Authorize stays withheld and Retry review appears): ${base}&fixture-review=fail`);
  // Step 1 itself: the default entry points rehearse the brand-new-username confirmation,
  // and these two rehearse the one-click existing account and its refused-prompt retry.
  console.log(`UI fixture only (existing account: Continue with passkey signs in on one click): ${base}&fixture-signin=existing`);
  console.log(`UI fixture only (existing account whose first authenticator prompt refuses, then retries from the retained challenge): ${base}&fixture-signin=refused`);
  // The redesigned workflow-first layout promotes exactly one focus card, so the two states
  // that have no request and no handoff need their own entry point: a usable pending link
  // is promoted to Activate your new project link, and once it is active the same page
  // becomes the tabbed Connections / Project links management view.
  console.log(`UI fixture only (pending-link focus card, then the tabbed management view after activating): http://127.0.0.1:${address.port}/connect`);
  // Defect 7: a pending generation that blocks an open handoff is promoted into 2. Activate
  // project link above 4. Bind project, and two of them keep the project link listing open
  // instead, because one card can name only one generation. The default handoff entry point
  // above already opens on that promoted card; this one rehearses the pair.
  console.log(`UI fixture only (two pending generations with an open handoff: the project link listing stays expanded): ${base}&fixture-links=pending-pair`);
  // Both selectors at once: step 3 renders above step 4 and both stay above the explicit
  // Show links & connections drawer trigger.
  console.log(`UI fixture only (OAuth request and project handoff open together): ${base}&request=fixture-request`);
});
