#!/usr/bin/env node
'use strict';
const fs=require('node:fs'),parse=require('./strict-json.cjs'),p=require('./protocol.cjs');
const MAX_BYTES=64*1024*1024;
function readBounded(source) {
 if(typeof source==='string'&&fs.statSync(source).size>MAX_BYTES) throw new Error('input exceeds 64 MiB');
 const bytes=fs.readFileSync(source);
 if(bytes.length>MAX_BYTES) throw new Error('input exceeds 64 MiB');
 return bytes;
}
function readUtf8(source) { return new TextDecoder('utf-8',{fatal:true}).decode(readBounded(source)); }
try {
 const args=process.argv.slice(2);
 if(args[0]==='generate') { const bytes=readBounded(args[1]);fs.writeFileSync(args[3],require('./measure.cjs').generate(parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes)),args[2],p.sha(bytes))); }
 else if(args[0]==='--version') console.log('harness-gate-http-contract-collector '+p.COLLECTOR.version);
 else if(args[0]==='project') console.log(p.canonical(require('./project.cjs')(parse(readUtf8(0)),args)));
 else {
  const request=parse(readUtf8(args[1]));
  console.log(p.canonical(args[0]==='discover'?{...p.discover(request),series:p.series(request)}:p.collect(request)));
 }
} catch(error) { console.error(error.message);process.exitCode=1; }
