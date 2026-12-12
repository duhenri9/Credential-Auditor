// Ephemeral local fixtures; no production trust root or SLSA level claim.
import {generateKeyPairSync,sign,createHash} from "node:crypto";
import {mkdtempSync,readFileSync,writeFileSync,rmSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {spawnSync} from "node:child_process";
import assert from "node:assert/strict";
import {evaluateSignedFixture} from "./signed-adapter.mjs";

const [verifier,keyHelper,fixture]=process.argv.slice(2);
assert.ok(verifier&&keyHelper&&fixture);
const dir=mkdtempSync(join(tmpdir(),"slsa-fixtures-"));
const sha=b=>createHash("sha256").update(b).digest("hex");
const pair=()=>generateKeyPairSync("ec",{namedCurve:"prime256v1"});
const pem=k=>k.publicKey.export({type:"spki",format:"pem"});
const payloadType="application/vnd.in-toto+json";
const bytes=v=>Buffer.from(JSON.stringify(v));
const envelope=(doc,key)=>{const p=bytes(doc);const pae=Buffer.concat([Buffer.from("DSSEv1 "+Buffer.byteLength(payloadType)+" "+payloadType+" "+p.length+" "),p]);return bytes({payloadType,payload:p.toString("base64"),signatures:[{keyid:"fixture",sig:sign("sha256",pae,key).toString("base64")}]});};
try {
 const builder=pair(),other=pair(),reviewer=pair();
 const identity=(name,k)=>{const p=join(dir,name);writeFileSync(p,pem(k),{mode:0o600});const r=spawnSync(keyHelper,[p],{encoding:"utf8",timeout:30000});assert.equal(r.status,0,r.stderr);assert.match(r.stdout,/^key::/);return r.stdout.trim();};
 const signer=identity("builder.pem",builder),otherSigner=identity("other.pem",other);
 const policy={repository:"git+https://example.com/repo",ref:"refs/heads/main",sourceCommit:"a".repeat(40),policyDigest:sha("fixture acceptance policy v1"),reviewer:"fixture-reviewer",verifier:"pinned-slsa-verifier",builder:"https://example.com/builder"};
 const trust={verifier,signer,verifierId:policy.verifier,builderPEM:pem(builder),reviewerPEM:pem(reviewer)};
 const artifact=Buffer.from("bounded release fixture\n");
 const doc=JSON.parse(readFileSync(fixture,"utf8"));
 doc.subject=[{name:"artifact.txt",digest:{sha256:sha(artifact)}}];
 doc.predicate.buildDefinition.externalParameters.ref=policy.ref;
 doc.predicate.buildDefinition.resolvedDependencies.push({uri:policy.repository,digest:{gitCommit:policy.sourceCommit}});
 const accepted={status:"ACCEPTED",repository:policy.repository,ref:policy.ref,sourceCommit:policy.sourceCommit,policyDigest:policy.policyDigest,producer:"fixture-producer",reviewer:policy.reviewer};
 const receipt=bytes(accepted),receiptSignature=sign("sha256",receipt,reviewer.privateKey);
 const good=envelope(doc,builder.privateKey);
 const base={policy,trust,artifact,receipt,receiptSignature,provenance:good};
 const cases=[];
 function test(name,changes,expected,reason,exit){const r=evaluateSignedFixture({...base,...changes});cases.push({name,...r});if(expected==="NOT_CONSISTENT")assert.notEqual(r.status,"CONSISTENT",name);else assert.equal(r.status,expected,name+": "+JSON.stringify(r));if(reason!==undefined)assert.equal(r.reason,reason,name);if(exit!==undefined)assert.equal(r.verifierExit,exit,name);}
 const alterDoc=fn=>{const x=structuredClone(doc);fn(x);return envelope(x,builder.privateKey);};
 const alterReceipt=fn=>{const x=structuredClone(accepted);fn(x);const b=bytes(x);return {receipt:b,receiptSignature:sign("sha256",b,reviewer.privateKey)};};
 test("signed matching release",{},"CONSISTENT");
 test("unsigned",{provenance:bytes(doc)},"MISMATCH","verifier_rejection",1);
 test("wrong signer",{provenance:envelope(doc,other.privateKey)},"MISMATCH","verifier_rejection",1);
 const staleDoc=structuredClone(doc);staleDoc.predicate.buildDefinition.resolvedDependencies.at(-1).digest.gitCommit="b".repeat(40);
 // Change signed metadata that the continuity evaluator does not compare.
 const metadataDoc=structuredClone(doc);metadataDoc.predicate.runDetails.metadata.invocationId="another-invocation";
 const tampered=JSON.parse(good.toString());tampered.payload=bytes(metadataDoc).toString("base64");
 test("tampered envelope",{provenance:bytes(tampered)},"MISMATCH","verifier_rejection",1);
 test("re-signed metadata control",{provenance:envelope(metadataDoc,builder.privateKey)},"CONSISTENT","identities_match_under_external_trust_assumptions",0);
 test("wrong artifact",{artifact:Buffer.from("changed bytes")},"MISMATCH","verifier_rejection",1);
 test("valid signature stale commit",{provenance:envelope(staleDoc,builder.privateKey)},"MISMATCH","source_commit",0);
 const stale=alterReceipt(x=>x.policyDigest=sha("old policy"));
 test("valid signature stale acceptance policy",stale,"MISMATCH");
 test("tampered acceptance receipt",{receipt:stale.receipt},"INDETERMINATE");
 test("wrong expected signer",{trust:{...trust,signer:otherSigner}},"MISMATCH","verifier_rejection",1);
 test("signed wrong ref",{provenance:alterDoc(x=>x.predicate.buildDefinition.externalParameters.ref="refs/heads/other")},"MISMATCH");
 test("shared authority key",{trust:{...trust,reviewerPEM:pem(builder)}},"MISMATCH");
 test("signed self acceptance",alterReceipt(x=>x.producer=x.reviewer),"MISMATCH");
 test("signed rejected acceptance",alterReceipt(x=>x.status="REJECTED"),"MISMATCH");
 test("signed missing status",alterReceipt(x=>delete x.status),"INDETERMINATE");
 test("unavailable verifier",{trust:{...trust,verifier:join(dir,"missing")}},"INDETERMINATE");
 test("wrong trusted verifier identity",{trust:{...trust,verifierId:"other"}},"MISMATCH");
 test("ambiguous signed source",{provenance:alterDoc(x=>x.predicate.buildDefinition.resolvedDependencies.push({uri:policy.repository,digest:{gitCommit:policy.sourceCommit}}))},"INDETERMINATE");
 console.log(JSON.stringify({scope:"fixture-only signed provenance, independently signed acceptance, reusable continuity module; no production trust or SLSA level claim",checks:cases.length,cases},null,2));
} finally {rmSync(dir,{recursive:true,force:true});}
