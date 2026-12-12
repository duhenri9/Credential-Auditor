// Local fixture-only integration. Ephemeral keys never leave the temp directory.
// Requires exact upstream verifier binary, upstream key-ID helper and fixture.
import { generateKeyPairSync, sign, verify, createHash } from "node:crypto";
import { mkdtempSync, readFileSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import assert from "node:assert/strict";

const [verifier,keyHelper,fixture] = process.argv.slice(2);
assert.ok(verifier && keyHelper && fixture,"expected verifier, key helper and upstream fixture");
const dir=mkdtempSync(join(tmpdir(),"supplychainproof-"));
const sha=b=>createHash("sha256").update(b).digest("hex");
const pair=()=>generateKeyPairSync("ec",{namedCurve:"prime256v1"});
const run=(cmd,args)=>spawnSync(cmd,args,{encoding:"utf8",timeout:30000,maxBuffer:1024*1024});
const write=(name,value)=>{const path=join(dir,name);writeFileSync(path,value,{mode:0o600});return path;};
const payloadType="application/vnd.in-toto+json";
const pae=b=>Buffer.concat([Buffer.from("DSSEv1 "+Buffer.byteLength(payloadType)+" "+payloadType+" "+b.length+" "),b]);
const envelope=(doc,key)=>{const p=Buffer.from(JSON.stringify(doc));return {payloadType,payload:p.toString("base64"),signatures:[{keyid:"fixture",sig:sign("sha256",pae(p),key).toString("base64")}]};};

try {
 const builder=pair(),other=pair(),reviewer=pair();
 const pub=write("builder.pem",builder.publicKey.export({type:"spki",format:"pem"}));
 const otherPub=write("other.pem",other.publicKey.export({type:"spki",format:"pem"}));
 const identity=path=>{const r=run(keyHelper,[path]);assert.equal(r.status,0,r.stderr);assert.match(r.stdout,/^key::/);return r.stdout.trim();};
 const signer=identity(pub),otherSigner=identity(otherPub);
 const artifact=write("artifact.txt","bounded release fixture\n"),badArtifact=write("other.txt","changed bytes\n");
 const source="git+https://example.com/repo",builderID="https://example.com/builder",commit="a".repeat(40);
 const policyDigest=sha("fixture acceptance policy v1");
 const doc=JSON.parse(readFileSync(fixture,"utf8"));
 doc.subject=[{name:"artifact.txt",digest:{sha256:sha(readFileSync(artifact))}}];
 // Explicit fixture commit claim inside the signed provenance payload.
 doc.predicate.buildDefinition.resolvedDependencies.push({uri:source,digest:{gitCommit:commit}});
 const receipt={repository:source,ref:"refs/heads/main",sourceCommit:commit,policyDigest,producer:"fixture-producer",reviewer:"fixture-reviewer"};
 const receiptBytes=Buffer.from(JSON.stringify(receipt)),receiptSig=sign("sha256",receiptBytes,reviewer.privateKey);
 const signed=envelope(doc,builder.privateKey);
 const good=write("valid.json",JSON.stringify(signed));
 const unsigned=write("unsigned.json",JSON.stringify(doc));
 const forged=write("wrong-signer.json",JSON.stringify(envelope(doc,other.privateKey)));
 const tampered=structuredClone(signed);
 const changed=structuredClone(doc);changed.predicate.buildDefinition.resolvedDependencies.at(-1).digest.gitCommit="b".repeat(40);
 tampered.payload=Buffer.from(JSON.stringify(changed)).toString("base64");
 const altered=write("altered.json",JSON.stringify(tampered));
 const stale=write("stale-signed.json",JSON.stringify(envelope(changed,builder.privateKey)));
 const verifyBuild=(path,held,expectedSigner=signer)=>run(verifier,["build","--require-signatures","--key",pub,"--key",otherPub,"--signer",expectedSigner,"--param","expected_source:"+source,"--param","trusted_builders:["+builderID+"]","--verbose",path,held]);
 const cases=[];
 function evaluate(name,path,held,acceptBytes=receiptBytes,acceptSig=receiptSig,expectedSigner=signer) {
   const r=verifyBuild(path,held,expectedSigner);
   const pass=r.status===0 && /^PASS\b/.test(r.stdout) && /\[PASS\].*builder-identity-bound/.test(r.stdout);
   let outcome="INDETERMINATE";
   if(r.status===1) outcome="MISMATCH";
   if(pass) {
     const authenticated=verify("sha256",acceptBytes,reviewer.publicKey,acceptSig);
     if(!authenticated) outcome="INDETERMINATE";
     else {
       const accepted=JSON.parse(acceptBytes.toString("utf8"));
       const attestation=JSON.parse(Buffer.from(JSON.parse(readFileSync(path,"utf8")).payload,"base64").toString("utf8"));
       const dependencies=attestation.predicate.buildDefinition.resolvedDependencies.filter(x=>x.uri===source);
       const match=dependencies.length===1 && dependencies[0].digest.gitCommit===commit && accepted.sourceCommit===commit && accepted.repository===source && accepted.ref==="refs/heads/main" && accepted.policyDigest===policyDigest && accepted.reviewer==="fixture-reviewer" && accepted.producer!==accepted.reviewer && attestation.subject.length===1 && attestation.subject[0].digest.sha256===sha(readFileSync(held));
       outcome=match?"CONSISTENT":"MISMATCH";
     }
   }
   cases.push({name,verifierExit:r.status,verifierPassAndBuilderBound:pass,outcome,verifierOutput:r.stdout.slice(0,10000),stderr:r.stderr.slice(0,2000)});
   return outcome;
 }
 assert.equal(evaluate("signed matching release",good,artifact),"CONSISTENT");
 for(const [name,path,held] of [["unsigned",unsigned,artifact],["wrong signer",forged,artifact],["tampered envelope",altered,artifact],["wrong artifact",good,badArtifact]]) assert.notEqual(evaluate(name,path,held),"CONSISTENT",name);
 assert.equal(evaluate("valid signature, stale commit",stale,artifact),"MISMATCH");
 const staleReceipt=Buffer.from(JSON.stringify({...receipt,policyDigest:sha("old policy")}));
 assert.equal(evaluate("valid signature, stale acceptance policy",good,artifact,staleReceipt,sign("sha256",staleReceipt,reviewer.privateKey)),"MISMATCH");
 assert.equal(evaluate("tampered acceptance receipt",good,artifact,staleReceipt,receiptSig),"INDETERMINATE");
 assert.notEqual(evaluate("wrong expected signer",good,artifact,receiptBytes,receiptSig,otherSigner),"CONSISTENT");
 console.log(JSON.stringify({scope:"fixture-only signed provenance and independently signed acceptance; no production trust root or SLSA level claim",checks:9,cases},null,2));
} finally {rmSync(dir,{recursive:true,force:true});}
