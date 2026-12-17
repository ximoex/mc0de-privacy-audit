#!/usr/bin/env node
"use strict";
const net = require("node:net");
// ===== mC0de net-safety v1.0.1 START =====
function expandIpv6Hextets(ip) {
  const normalized = String(ip || "")
    .toLowerCase()
    .replace(/^\[|\]$/g, "");
  if (normalized.includes(".")) {
    // Dotted IPv4 tail (e.g. ::ffff:127.0.0.1) — split and convert last part later via caller.
  }
  const sides = normalized.split("::");
  if (sides.length > 2) return null;
  const head = sides[0] ? sides[0].split(":") : [];
  const tail = sides.length === 2 && sides[1] ? sides[1].split(":") : [];
  if (sides.length === 1) {
    if (head.length !== 8) return null;
    return head.map((h) => h || "0");
  }
  // Drop a trailing dotted IPv4 from tail for hextet count, expand as two hextets.
  let ipv4Tail = null;
  if (tail.length && /^\d+\.\d+\.\d+\.\d+$/.test(tail[tail.length - 1])) {
    ipv4Tail = tail.pop().split(".").map(Number);
  }
  const missing = 8 - head.length - tail.length - (ipv4Tail ? 2 : 0);
  if (missing < 0) return null;
  const mid = Array(missing).fill("0");
  const hextets = [...head, ...mid, ...tail];
  if (ipv4Tail) {
    hextets.push(((ipv4Tail[0] << 8) | ipv4Tail[1]).toString(16));
    hextets.push(((ipv4Tail[2] << 8) | ipv4Tail[3]).toString(16));
  }
  if (hextets.length !== 8) return null;
  return hextets.map((h) => h || "0");
}

function ipv4FromHextetPair(hi, lo) {
  const a = parseInt(hi, 16);
  const b = parseInt(lo, 16);
  if (!Number.isFinite(a) || !Number.isFinite(b)) return null;
  return `${(a >> 8) & 255}.${a & 255}.${(b >> 8) & 255}.${b & 255}`;
}

function isPrivateIp(ip) {
  if (!ip) return false;
  const clean = String(ip).replace(/^\[|\]$/g, "");
  if (net.isIPv4(clean)) {
    const parts = clean.split(".").map(Number);
    if (parts[0] === 10) return true;
    if (parts[0] === 127) return true;
    if (parts[0] === 0) return true;
    if (parts[0] === 169 && parts[1] === 254) return true;
    if (parts[0] === 192 && parts[1] === 168) return true;
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
    if (parts[0] === 100 && parts[1] >= 64 && parts[1] <= 127) return true; // CGNAT
    return false;
  }
  if (net.isIPv6(clean)) {
    const hextets = expandIpv6Hextets(clean);
    if (!hextets) return false;
    const first = parseInt(hextets[0], 16);
    // Loopback ::1 and unspecified ::
    const allZero = hextets.every((h) => parseInt(h, 16) === 0);
    if (allZero) return true;
    if (
      hextets.slice(0, 7).every((h) => parseInt(h, 16) === 0) &&
      parseInt(hextets[7], 16) === 1
    ) {
      return true;
    }
    // Unique local fc00::/7
    if ((first & 0xfe00) === 0xfc00) return true;
    // Link-local fe80::/10
    if ((first & 0xffc0) === 0xfe80) return true;
    // IPv4-mapped ::ffff:0:0/96 (dotted or hex, e.g. ::ffff:7f00:1)
    const mapped =
      hextets.slice(0, 5).every((h) => parseInt(h, 16) === 0) &&
      parseInt(hextets[5], 16) === 0xffff;
    if (mapped) {
      const v4 = ipv4FromHextetPair(hextets[6], hextets[7]);
      return v4 ? isPrivateIp(v4) : false;
    }
    // Deprecated IPv4-compatible ::a.b.c.d (hex form in last 32 bits)
    if (hextets.slice(0, 6).every((h) => parseInt(h, 16) === 0)) {
      const v4 = ipv4FromHextetPair(hextets[6], hextets[7]);
      if (v4 && v4 !== "0.0.0.0" && v4 !== "0.0.0.1") return isPrivateIp(v4);
    }
    return false;
  }
  return false;
}

// Supplement the immutable shared check with non-public special-use ranges.
function nonPublic(address) {
  if (!net.isIP(address) || isPrivateIp(address)) return true;
  if (net.isIPv4(address)) {
    const [a,b,c,d] = address.split(".").map(Number);
    return a >= 224 || (a === 192 && (
      (b === 0 && (c === 2 || (c === 0 && d !== 9 && d !== 10))) ||
      (b === 88 && c === 99))) ||
      (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) ||
      (a === 203 && b === 0 && c === 113);
  }
  const [a,b] = expandIpv6Hextets(address).map(h => parseInt(h,16));
  return (a & 0xe000) !== 0x2000 || a === 0x2002 ||
    (a === 0x2001 && (b < 0x200 || b === 0xdb8)) ||
    (a === 0x3fff && b < 0x1000);
}
// ===== mC0de net-safety v1.0.1 END =====

const fs = require("node:fs");
const dns = require("node:dns").promises;
const http = require("node:http");
const https = require("node:https");
const zlib = require("node:zlib");
const { Writable } = require("node:stream");
const { pipeline } = require("node:stream/promises");
const { performance } = require("node:perf_hooks");

const PRODUCT = "mc0de-privacy-audit";
const VERSION = "1.0.0";
const UA = "mC0de/" + PRODUCT;
const REDIRECT = new Set([301,302,303,307,308]);
const LIMIT = { page: 2097152, robots: 524288, requests: 100, gap: 250, requestMs: 10000, overallMs: 60000 };
const HELP="Usage: "+PRODUCT+" URL [--json] [--quiet] [--output PATH]\n--help | --version\nReview static privacy indicators on one final HTML page.";
class Unsafe extends Error {}
class Invalid extends Error {}
class Stop extends Error {
  constructor(code) { super(); this.reason = code; }
}

function parse(args) {
  if (args.length === 1 && ["--help","--version"].includes(args[0]))
    return { text: args[0] === "--help" ? HELP : VERSION };
  const options = { max: 5 };
  const seen = new Set();
  for (let i=0; i<args.length; i++) {
    const arg = args[i];
    if (!arg.startsWith("-")) {
      if (options.input !== undefined) throw new Invalid();
      options.input = arg;
      continue;
    }
    if (seen.has(arg)) throw new Invalid();
    seen.add(arg);
    if (arg === "--quiet" || arg === "--json") options[arg.slice(2)] = true;
    else if (arg === "--output") {
      const value = args[++i];
      if (!value || value.startsWith("-") || !value.trim()) throw new Invalid();
      if (arg === "--output") options.output = value;
    } else throw new Invalid();
  }
  if (!options.input || !/^https?:\/\/[^/\\?#\s]/i.test(options.input)) throw new Invalid();
  return options;
}

function target(raw, base) {
  if (typeof raw !== "string" || !raw.trim() || /[\x00-\x20\\\x7f]|%(?![a-f\d]{2})/i.test(raw)) throw new Invalid();
  let url;
  try { url = new URL(raw, base); } catch { throw new Invalid(); }
  if (!["http:","https:"].includes(url.protocol) || url.username || url.password) throw new Unsafe();
  for (const [key,value] of url.searchParams) {
    if (/^(?:accesstoken|refreshtoken|idtoken|sessionid|clientsecret|apikey|authkey|authtoken|authorization|password|passwd|signature|privatekey|token|secret|pwd)$/i.test(key.replace(/[^a-z0-9]/gi,""))) throw new Unsafe();
    if (/(?:^|[^a-z0-9])(?:access[-_]?token|refresh[-_]?token|id[-_]?token|token|api[-_]?key|auth(?:orization)?|password|passwd|pwd|secret|session(?:id)?|sid|key|jwt|sig(?:nature)?|credential|code)(?:$|[^a-z0-9])|^x-(?:amz|goog)-/i.test(key)
      || /(?:bearer\s+|gh[pousr]_|github_pat_|glpat-|xox[baprs]-|sk-|npm_|AIza|sk_(?:test|live)_|AKIA[A-Z0-9]{16}|eyJ[\w-]+\.[\w-]+\.|[a-z0-9_+/-]{32,})/i.test(value))
      throw new Unsafe();
  }
  url.hash = "";
  const host = url.hostname.replace(/^\[|\]$/g,"");
  if (net.isIP(host) && nonPublic(host)) throw new Unsafe();
  return url;
}

// Decode unreserved octets only. Encoded reserved characters stay distinct.
function canonical(s) {
  return s.replace(/%[a-f0-9]{2}|[^\x00-\x7f]/giu, token => {
    if (token[0] !== "%") return encodeURIComponent(token);
    const ch = String.fromCharCode(parseInt(token.slice(1),16));
    return /[a-z0-9._~-]/i.test(ch) ? ch : token.toUpperCase();
  });
}

// Match literal segments in order, without building a backtracking regexp.
function matches(path, pattern) {
  const anchored = pattern.endsWith("$");
  const parts = (anchored ? pattern.slice(0,-1) : pattern).split("*");
  if (!path.startsWith(parts[0])) return false;
  if (parts.length === 1) return !anchored || path === parts[0];
  let pos = parts[0].length;
  for (let i=1; i<parts.length; i++) {
    const part = parts[i];
    if (anchored && i === parts.length-1) return path.endsWith(part) && path.length-part.length >= pos;
    const at = path.indexOf(part,pos);
    if (at < 0) return false;
    pos = at + part.length;
  }
  return true;
}

function robots(text) {
  const specific = [], general = [];
  let agents = [], started = false, matched = false;
  for (const line of text.split(/\r\n?|\n/)) {
    const plain = line.split("#",1)[0];
    const colon = plain.indexOf(":");
    if (colon<0) continue;
    const field = plain.slice(0,colon).trim().toLowerCase();
    const value = plain.slice(colon+1).trim();
    if (field === "user-agent") {
      if (started) { agents = []; started = false; }
      const agent = value.toLowerCase();
      if (agent) agents.push(agent);
      if (agent==="mc0de" || agent===PRODUCT || agent===UA.toLowerCase()) matched=true;
    } else if (field === "allow" || field === "disallow") {
      started = true;
      if (!value.startsWith("/")) continue;
      const pattern = canonical(value);
      const rule = { pattern, allow: field === "allow",
        length: pattern.replace(/%[0-9A-F]{2}/g,"x").replace(/\*/g,"").replace(/\$$/,"").length };
      if (agents.some(a=>a==="mc0de" || a===PRODUCT || a===UA.toLowerCase())) specific.push(rule);
      else if (agents.includes("*")) general.push(rule);
    }
  }
  const rules = matched ? specific : general;
  return url => {
    const path = canonical(url.pathname + url.search);
    let best = -1, allowed = true;
    for (const r of rules) {
      if ((r.length>best || (r.length===best && r.allow)) && matches(path,r.pattern)) {
        best = r.length;
        allowed = r.allow;
      }
    }
    return allowed;
  };
}

function nativeGet(url, address, signal) {
  const secure = url.protocol === "https:";
  const host = url.hostname.replace(/^\[|\]$/g,"");
  return new Promise((resolve,reject)=>{
    const req = (secure ? https : http).request({
      hostname:address, port:url.port || (secure ? 443 : 80),
      method:"GET", path:url.pathname+url.search, agent:false, signal,
      servername: net.isIP(host) ? "" : host, rejectUnauthorized:true,
      headers:{Host:url.host,"User-Agent":UA,"Accept-Encoding":"gzip, deflate, br",Connection:"close"}
    },resolve);
    req.once("error",reject);
    req.end();
  });
}

async function consume(response, kind, signal) {
  const chunks=[];
  let bytes=0;
  const stages=[response];
  const enc=String(response.headers["content-encoding"] || "identity").trim().toLowerCase();
  if (enc==="gzip") stages.push(zlib.createGunzip());
  else if (enc==="br") stages.push(zlib.createBrotliDecompress());
  else if (enc==="deflate") stages.push(zlib.createInflate());
  else if (enc!=="identity") { response.destroy(); throw new Stop("ENCODING"); }
  stages.push(new Writable({write(chunk,_,cb){
    bytes+=chunk.length;
    if (bytes>LIMIT[kind]) return cb(new Stop("BODY_LIMIT"));
    chunks.push(chunk);
    cb();
  }}));
  await pipeline(...stages,{signal});
  return Buffer.concat(chunks).toString("utf8");
}

function session(io,counts) {
  const now=io.now || (()=>performance.now());
  const sleep=io.sleep || (ms=>new Promise(r=>setTimeout(r,ms)));
  const deadline=now()+LIMIT.overallMs;
  const last=new Map(), policies=new Map();

  async function request(url,kind) {
    if (counts.requests>=LIMIT.requests) throw new Stop("REQUEST_LIMIT");
    const until=Math.min(deadline,now()+LIMIT.requestMs);
    const check=()=>{
      if (now()>=until) throw new Stop(until===deadline?"OVERALL_TIMEOUT":"TIMEOUT");
    };
    check();
    const ctr=new AbortController();
    let timer;
    const expiry=new Promise((_,reject)=>{
      timer=setTimeout(()=>{
        reject(new Stop(until===deadline?"OVERALL_TIMEOUT":"TIMEOUT"));
        ctr.abort();
      }, Math.ceil(until-now()));
    });
    const task=async()=>{
      const host=url.hostname.replace(/^\[|\]$/g,"");
      const answers=net.isIP(host) ? [{address:host}] :
        await (io.lookup || dns.lookup)(host,{all:true,verbatim:true});
      check();
      if (!answers.length) throw new Stop("DNS");
      if (answers.some(row=>nonPublic(row.address))) throw new Unsafe();
      const address=answers[0].address;
      const previous=last.get(url.origin);
      while (previous!==undefined && now()-previous<LIMIT.gap) {
        await sleep(Math.ceil(LIMIT.gap-(now()-previous)));
        check();
      }
      check();
      if (ctr.signal.aborted) throw new Stop("TIMEOUT");
      counts.requests++;
      if (kind==="robots") counts.robots++;
      last.set(url.origin,now());
      const res=await (io.get || nativeGet)(url,address,ctr.signal);
      if (ctr.signal.aborted) { res.destroy(); throw new Stop("TIMEOUT"); }
      const body=await consume(res,kind,ctr.signal);
      check();
      return {status:res.statusCode,location:res.headers.location,
        headers:res.headers,edge: Object.hasOwn(res.headers,"cf-ray"),body};
    };
    try { return await Promise.race([task(),expiry]); }
    finally { clearTimeout(timer); }
  }

  async function allowed(url) {
    if (!policies.has(url.origin)) {
      let next=new URL("/robots.txt",url);
      const visited=new Set();
      for (;;) {
        if (visited.has(next.href) || visited.size>5) throw new Stop("ROBOTS_REDIRECT");
        visited.add(next.href);
        let reply;
        try { reply=await request(next,"robots"); }
        catch(e) {
          if (e instanceof Unsafe && visited.size>1) throw new Stop("ROBOTS_REDIRECT");
          throw e;
        }
        const {status,location,body}=reply;
        if (REDIRECT.has(status)) {
          let dest;
          try { dest=target(location,next); } catch { throw new Stop("ROBOTS_REDIRECT"); }
          if(next.protocol==="https:" && dest.protocol==="http:") throw new Stop("ROBOTS_REDIRECT");
          next=dest;
          continue;
        }
        if (status>=200 && status<300) policies.set(url.origin,robots(body));
        else if(status>=400 && status<500 && status!==429) policies.set(url.origin,()=>true);
        else throw new Stop("ROBOTS_UNAVAILABLE");
        break;
      }
    }
    return policies.get(url.origin)(url);
  }
  return {request,allowed};
}

function numericId(map,key) {
  if (!map.has(key)) map.set(key,map.size+1);
  return map.get(key);
}

async function trace(options,io={}) {
  let url=target(options.input);
  const origins=new Map(), paths=new Map(), visited=new Set();
  const counts={requests:0,robots:0,hops:0,findings:0};
  const results=[],findings=[];
  const report={product:PRODUCT,version:VERSION,complete:false,findings,counts,results};
  const {request,allowed}=session(io,counts);
  const finish=(complete,reason,rule)=>{
    report.complete=complete;
    if(reason) report.reason=reason;
    
    counts.hops=results.length;
    counts.findings=findings.length;
    return report;
  };
  try {
    for (;;) {
      if (!await allowed(url)) return finish(false,"ROBOTS_DISALLOWED");
      visited.add(url.href);
      const {status,location,edge,headers,body}=await request(url,"page");
      const hop={hop:results.length+1,scheme:url.protocol.slice(0,-1),
        originId:numericId(origins,url.origin),pathId:numericId(paths,url.origin+url.pathname),
        status,originChange:false,downgrade:false};
      results.push(hop);
      if(status>=200&&status<300){
        if(!/^text\/html(?:\s*;|$)/i.test(headers["content-type"]||""))return finish(false,"NOT_HTML");
        const doc=tokenize(body);
        audit(doc,url,headers,report);
        return finish(doc.valid,doc.valid?null:"MARKUP");
      }
      if(status>=400)return finish(false,"HTTP_ERROR");
      if (!REDIRECT.has(status)) return finish(false,"UNHANDLED_STATUS");
      let next;
      try { next=target(location,url); }
      catch(e) {
        if (e instanceof Invalid) return finish(false,"INVALID_LOCATION");
        throw e;
      }
      hop.originChange=next.origin!==url.origin;
      hop.downgrade=url.protocol==="https:" && next.protocol==="http:";
      if (hop.downgrade) return finish(false,"DOWNGRADE");
      if (visited.has(next.href)) return finish(false,"LOOP");
      if (results.length>options.max) return finish(false,"HOP_LIMIT");
      url=next;
    }
  } catch(e) {
    if (e instanceof Unsafe && !results.length) throw e;
    return finish(false,e instanceof Stop ? e.reason : e instanceof Unsafe ? "UNSAFE_REDIRECT" : "NETWORK_ERROR");
  }
}

function summary(r) {
  return [
    "mc0de-privacy-audit "+VERSION+" | "+(r.complete?"Complete":"Incomplete"),
    ...r.results.map(h=>"Hop "+h.hop+" | "+h.scheme+" origin "+h.originId+" path "+h.pathId+
      " | HTTP "+h.status+(h.originChange?" | origin changes":"")+(h.downgrade?" | downgrade":"")),
    ...r.findings.map(f=>f.ruleId+" | record "+f.location),
    ...(r.reason && !r.findings.length ? ["Stopped: "+r.reason] : []),
    r.counts.hops+" hops, "+r.counts.requests+" requests ("+r.counts.robots+" robots), "+r.counts.findings+" findings"
  ].join("\n");
}

function exportJson(file,json) {
  const fd=fs.openSync(file,"wx",0o600);
  try { fs.writeFileSync(fd,json,"utf8"); } finally { fs.closeSync(fd); }
}
async function main(args,io={}) {
  const out=io.out || (str=>process.stdout.write(str+"\n"));
  const err=io.err || (str=>process.stderr.write(str+"\n"));
  try {
    const options=parse(args);
    if (options.text) { out(options.text); return 0; }
    const report=await trace(options,io);
    const json=JSON.stringify(report);
    if(options.output) {
      try { exportJson(options.output,json+"\n"); }
      catch(e) {
        err(e.code==="EEXIST" ? "File exists: choose another filename or delete it yourself." :
          "Export failed. A newly created report may be partial.");
        return 1;
      }
    }
    out(options.json ? json : summary(report));
    return report.complete && !report.findings.length ? 0 : 2;
  } catch(e) {
    err(e instanceof Unsafe ? "Refused unsafe target." : e instanceof Invalid ?
      "Invalid arguments or URL. Use --help for usage." : "Audit failed.");
    return 1;
  }
}
if(require.main===module) main(process.argv.slice(2)).then(code=>{process.exitCode=code;});
module.exports={main,robots,nonPublic,session};



function entities(text){
  const named={amp:'&',lt:'<',gt:'>',quot:'"',apos:"'",nbsp:' '};
  return text.replace(/&(amp|lt|gt|quot|apos|nbsp|#x[\da-f]+|#\d+);/gi,(_,name)=>{
    if(name[0]!=='#')return named[name.toLowerCase()];
    const code=name[1].toLowerCase()==='x'?parseInt(name.slice(2),16):Number(name.slice(1));
    return code>0&&code<=0x10ffff?String.fromCodePoint(code):'\ufffd';
  });
}
function tokenize(html){
  const nodes=[],stack=[],voids=new Set('area base br col embed hr img input link meta param source track wbr'.split(' '));
  let i=0,valid=!html.includes('\ufffd'),attributes=0;
  function text(value){
    if(entities(value).trim())for(const n of stack)n.text=true;
  }
  while(i<html.length){
    if(html[i]!=='<'){
      let j=html.indexOf('<',i);if(j<0)j=html.length;
      text(html.slice(i,j));i=j;continue;
    }
    if(html.startsWith('<!--',i)){
      const end=html.indexOf('-->',i+4);if(end<0){valid=false;break;}
      i=end+3;continue;
    }
    if(!/[a-z/!?]/i.test(html[i+1]||'')){i++;continue;}
    let quote='',j=i+1;
    for(;j<html.length&&j-i<=65536;j++){
      const ch=html[j];
      if(quote){if(ch===quote)quote='';}
      else if(ch==='"'||ch==="'")quote=ch;
      else if(ch==='>')break;
      else if(ch==='<'){valid=false;break;}
    }
    if(html[j]!=='>'){valid=false;break;}
    const raw=html.slice(i+1,j);i=j+1;
    if(/^[!?]/.test(raw))continue;
    const match=/^(\/?)([A-Za-z][\w:.-]*)(?=[\s/]|$)/.exec(raw);
    if(!match){valid=false;continue;}
    const tag=match[2].toLowerCase();
    if(match[1]){
      let k=stack.length-1;while(k>=0&&stack[k].tag!==tag)k--;
      if(k>=0)stack.length=k;
      else if(/^(form|label|title|script)$/.test(tag))valid=false;
      continue;
    }
    if(nodes.length>=50000||stack.length>=256){valid=false;break;}
    const attrs=Object.create(null);
    const re=/\s+([^\s"'<>\/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>]+)))?/y;
    let at=match[0].length;
    while(at<raw.length){
      re.lastIndex=at;const token=re.exec(raw);
      if(!token){if(!/^\s*\/?\s*$/.test(raw.slice(at)))valid=false;break;}
      if(++attributes>100000){valid=false;break;}
      const key=token[1].toLowerCase();
      if(Object.hasOwn(attrs,key))valid=false;
      else attrs[key]=entities(token[2]??token[3]??token[4]??'');
      at=re.lastIndex;
    }
    const node={tag,attrs,id:nodes.length+1,parent:stack.at(-1),text:false};
    nodes.push(node);
    if(['script','style','title','textarea'].includes(tag)){
      const close=new RegExp('</'+tag+'\\s*>','ig');close.lastIndex=i;
      const end=close.exec(html);if(!end){valid=false;break;}
      if(tag==='title'||tag==='textarea')node.text=!!entities(html.slice(i,end.index)).trim();
      i=close.lastIndex;
    }else if(!voids.has(tag)&&!raw.endsWith('/'))stack.push(node);
  }
  if(stack.some(n=>n.tag==='form'||n.tag==='label'))valid=false;
  return {nodes,valid};
}
function ancestor(node,tag){
  for(let p=node.parent;p;p=p.parent)if(p.tag===tag)return p;
}

function audit(doc,url,headers,r){
  const flag=(ruleId,location)=>r.findings.push({ruleId,location});
  const raw=headers['set-cookie']||[],cookies=Array.isArray(raw)?raw:[raw];
  r.counts.cookies=cookies.length;
  cookies.forEach((cookie,i)=>{
    const attributes=cookie.split(';').slice(1).map(x=>x.trim().toLowerCase());
    const has=name=>attributes.some(x=>x.split('=',1)[0].trim()===name);
    const secure=has('secure');
    if(url.protocol==='https:'&&!secure)flag('PA-001',i+1);
    if(!has('httponly'))flag('PA-002',i+1);
    if(!secure&&attributes.some(x=>/^samesite\s*=\s*none$/.test(x)))flag('PA-003',i+1);
  });
  const origins=new Set(),forms=new Set(),byId=new Map();
  let base=url;
  const baseNode=doc.nodes.find(n=>n.tag==='base'&&n.attrs.href);
  if(baseNode)try{base=new URL(baseNode.attrs.href,url);}catch{doc.valid=false;}
  for(const n of doc.nodes)if(n.tag==='form'&&n.attrs.id)byId.set(n.attrs.id,n);
  for(const n of doc.nodes){
    const a=n.attrs;
    const ref=n.tag==='link'?a.href:['img','script','iframe'].includes(n.tag)?a.src:null;
    if(ref){
      try{
        const u=new URL(ref,base);
        if(['http:','https:'].includes(u.protocol)&&u.origin!==url.origin&&!origins.has(u.origin)){
          origins.add(u.origin);flag('PA-004',n.id);
        }
      }catch{doc.valid=false;}
    }
    if(n.tag==='input'&&a.type?.trim().toLowerCase()==='password'){
      const form=a.form?byId.get(a.form):ancestor(n,'form');
      if(form&&!['post','dialog'].includes(form.attrs.method?.trim().toLowerCase()))forms.add(form.id);
    }
  }
  for(const id of forms)flag('PA-005',id);
  r.counts.thirdPartyOrigins=origins.size;
}

