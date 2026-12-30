#!/usr/bin/env node
/**
 * docx-xray-cli.mjs — Zero-dependency Node.js 22+ file privacy metadata scanner.
 * Scans .docx / .xlsx / .pptx / .jpg / .jpeg / .png / .har locally (read-only CLI).
 * For interactive visual X-Ray + one-click lossless scrubbing, visit https://xiaofuqi.me/xray/
 */
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';

const UTF8 = new TextDecoder('utf-8');
const PNG_SIG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const SENSITIVE_HEADERS = new Set(['cookie', 'set-cookie', 'authorization', 'proxy-authorization', 'x-api-key', 'api-key', 'x-auth-token']);
const SENSITIVE_QUERY_RE = /(?:token|key|secret|password|passwd|auth|code|session|jwt|sig)/i;
const SECRET_BODY_RE = /\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b|\bsk-[A-Za-z0-9_-]{16,}\b|\bghp_[A-Za-z0-9_]{16,}\b|\bgh[ousr]_[A-Za-z0-9_]{20,}\b|\bAKIA[0-9A-Z]{16}\b|\bBearer\s+[A-Za-z0-9._\-+/=]{8,}|"(?:password|passwd|secret|token|api_?key|client_?secret|access_?token|refresh_?token|id_?token)"\s*:\s*"[^"]+"/i;

function extractTag(xml, tag) {
  const esc = tag.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const m = new RegExp(`<${esc}(?:\\s[^>]*)?>([\\s\\S]*?)<\\/${esc}>`).exec(xml);
  return m ? m[1].replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&').trim() : '';
}

function unzipEntries(buf) {
  const minOff = Math.max(0, buf.length - 65557);
  let eocd = -1;
  for (let i = buf.length - 22; i >= minOff; i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error('Invalid ZIP/OpenXML container: EOCD missing.');
  const count = buf.readUInt16LE(eocd + 10);
  let ptr = buf.readUInt32LE(eocd + 16);
  const map = new Map();
  for (let i = 0; i < count; i++) {
    if (ptr + 46 > buf.length || buf.readUInt32LE(ptr) !== 0x02014b50) {
      throw new Error(`Invalid ZIP Central Directory header at entry ${i}.`);
    }
    const method = buf.readUInt16LE(ptr + 10);
    const compSize = buf.readUInt32LE(ptr + 20);
    const nameLen = buf.readUInt16LE(ptr + 28);
    const extraLen = buf.readUInt16LE(ptr + 30);
    const commentLen = buf.readUInt16LE(ptr + 32);
    const lfh = buf.readUInt32LE(ptr + 42);
    const name = UTF8.decode(buf.subarray(ptr + 46, ptr + 46 + nameLen));
    ptr += 46 + nameLen + extraLen + commentLen;
    if (lfh + 30 > buf.length || buf.readUInt32LE(lfh) !== 0x04034b50) {
      throw new Error(`Invalid ZIP Local File Header for ${name}.`);
    }
    const lNameLen = buf.readUInt16LE(lfh + 26);
    const lExtraLen = buf.readUInt16LE(lfh + 28);
    const start = lfh + 30 + lNameLen + lExtraLen;
    if (start + compSize > buf.length) {
      throw new Error(`Truncated ZIP entry data for ${name}.`);
    }
    const raw = buf.subarray(start, start + compSize);
    let data;
    if (method === 0) data = raw;
    else if (method === 8) data = zlib.inflateRawSync(raw);
    else throw new Error(`Unsupported ZIP compression method ${method} in ${name}.`);
    map.set(name.toLowerCase(), { name, data });
  }
  return map;
}

function scanOpenXml(buf) {
  const map = unzipEntries(buf);
  const findings = [];
  const core = map.get('docprops/core.xml');
  if (core) {
    const xml = UTF8.decode(core.data);
    for (const [tag, label] of [['dc:creator', 'Author'], ['cp:lastModifiedBy', 'LastModifiedBy'], ['cp:revision', 'Revision'], ['dc:subject', 'Subject']]) {
      const val = extractTag(xml, tag);
      if (val && !(tag === 'cp:revision' && val === '1')) findings.push({ severity: tag === 'dc:creator' || tag === 'cp:lastModifiedBy' ? 'HIGH' : 'MED', where: 'docProps/core.xml', label, value: val });
    }
  }
  const app = map.get('docprops/app.xml');
  if (app) {
    const xml = UTF8.decode(app.data);
    const company = extractTag(xml, 'Company');
    const manager = extractTag(xml, 'Manager');
    const tpl = extractTag(xml, 'Template');
    const mins = parseInt(extractTag(xml, 'TotalTime'), 10);
    if (company) findings.push({ severity: 'HIGH', where: 'docProps/app.xml', label: 'Company', value: company });
    if (manager) findings.push({ severity: 'HIGH', where: 'docProps/app.xml', label: 'Manager', value: manager });
    if (tpl && tpl.toLowerCase() !== 'normal.dotm') findings.push({ severity: 'MED', where: 'docProps/app.xml', label: 'Template', value: tpl });
    if (Number.isFinite(mins) && mins > 0) findings.push({ severity: 'MED', where: 'docProps/app.xml', label: 'TotalTime', value: `${mins} min` });
  }
  const customParts = [...map.keys()].filter((k) => k === 'docprops/custom.xml' || k.startsWith('customxml/'));
  if (customParts.length > 0) findings.push({ severity: 'HIGH', where: 'customXml', label: 'CustomParts', value: `${customParts.length} part(s)` });
  const doc = map.get('word/document.xml');
  if (doc) {
    const xml = UTF8.decode(doc.data);
    const dels = [...xml.matchAll(/<w:del(?=\s|>)[^>]*>([\s\S]*?)<\/w:del>/g)];
    if (dels.length > 0) findings.push({ severity: 'HIGH', where: 'word/document.xml', label: 'TrackChangesDel', value: `${dels.length} <w:del> block(s)` });
    const ins = [...xml.matchAll(/<w:ins(?=\s|>)[^>]*>/g)];
    if (ins.length > 0) findings.push({ severity: 'MED', where: 'word/document.xml', label: 'TrackChangesIns', value: `${ins.length} <w:ins> node(s)` });
    if (/<w:vanish(?=\s|>|\/)/.test(xml)) findings.push({ severity: 'HIGH', where: 'word/document.xml', label: 'HiddenVanish', value: 'Contains <w:vanish> text' });
  }
  if (map.has('word/comments.xml')) {
    const cxml = UTF8.decode(map.get('word/comments.xml').data);
    const cnt = (cxml.match(/<w:comment(?=\s|>)/g) || []).length;
    if (cnt > 0) findings.push({ severity: 'HIGH', where: 'word/comments.xml', label: 'Comments', value: `${cnt} comment(s)` });
  }
  return findings;
}

function scanJpeg(buf) {
  if (buf.length < 4 || buf[0] !== 0xff || buf[1] !== 0xd8) {
    throw new Error('Invalid JPEG file: missing SOI marker.');
  }
  const findings = [];
  let pos = 2;
  while (pos < buf.length) {
    if (buf[pos] !== 0xff) {
      throw new Error(`Malformed JPEG marker stream at offset ${pos}.`);
    }
    while (pos < buf.length && buf[pos] === 0xff) pos++;
    if (pos >= buf.length) break;
    const low = buf[pos++];
    const marker = (0xff << 8) | low;
    if (marker === 0xffda || marker === 0xffd9) break;
    if ((low >= 0xd0 && low <= 0xd7) || low === 0x01 || low === 0xd8) continue;
    if (pos + 2 > buf.length) {
      throw new Error(`Truncated JPEG segment length at offset ${pos}.`);
    }
    const len = buf.readUInt16BE(pos);
    if (len < 2 || pos + len > buf.length) {
      throw new Error(`Invalid JPEG segment length ${len} at offset ${pos}.`);
    }
    const payload = buf.subarray(pos + 2, pos + len);
    if (marker === 0xffe1) {
      const tag = payload.subarray(0, 6).toString('ascii') === 'Exif\0\0' ? 'EXIF/APP1' : 'APP1/XMP';
      findings.push({ severity: 'HIGH', where: 'JPEG 0xFFE1', label: tag, value: `${len - 2} B` });
    } else if (marker === 0xffed) {
      findings.push({ severity: 'MED', where: 'JPEG 0xFFED', label: 'IPTC/APP13', value: `${len - 2} B` });
    } else if (marker === 0xfffe) {
      findings.push({ severity: 'MED', where: 'JPEG 0xFFFE', label: 'COM', value: payload.toString('utf8').slice(0, 80) });
    }
    pos += len;
  }
  return findings;
}

function scanPng(buf) {
  const findings = [];
  let pos = 8;
  while (pos < buf.length) {
    if (pos + 12 > buf.length) {
      throw new Error(`Truncated PNG chunk header at offset ${pos}.`);
    }
    const len = buf.readUInt32BE(pos);
    const type = buf.subarray(pos + 4, pos + 8).toString('ascii');
    if (pos + 12 + len > buf.length) {
      throw new Error(`Truncated PNG chunk "${type}" at offset ${pos}.`);
    }
    if (['tEXt', 'iTXt', 'zTXt', 'eXIf', 'tIME'].includes(type)) {
      const preview = type === 'tEXt' ? buf.subarray(pos + 8, pos + 8 + Math.min(len, 100)).toString('utf8').replace(/\0/g, '=') : `${len} B`;
      findings.push({ severity: type === 'tIME' ? 'LOW' : 'HIGH', where: `PNG ${type}`, label: type, value: preview });
    }
    pos += 12 + len;
    if (type === 'IEND') break;
  }
  return findings;
}

function scanHar(buf) {
  const har = JSON.parse(UTF8.decode(buf));
  const findings = [];
  const entries = har?.log?.entries || [];
  entries.forEach((e, idx) => {
    for (const h of [...(e.request?.headers || []), ...(e.response?.headers || [])]) {
      if (SENSITIVE_HEADERS.has(String(h.name || '').toLowerCase()) && h.value) {
        findings.push({ severity: 'HIGH', where: `entry[${idx}]`, label: `Header:${h.name}`, value: `${String(h.value).slice(0, 8)}...` });
      }
    }
    if ((e.request?.cookies || []).length > 0) findings.push({ severity: 'HIGH', where: `entry[${idx}]`, label: 'RequestCookies', value: `${e.request.cookies.length} cookie(s)` });
    if ((e.response?.cookies || []).length > 0) findings.push({ severity: 'HIGH', where: `entry[${idx}]`, label: 'ResponseCookies', value: `${e.response.cookies.length} cookie(s)` });
    for (const q of e.request?.queryString || []) {
      if (SENSITIVE_QUERY_RE.test(q.name || '') && q.value) findings.push({ severity: 'HIGH', where: `entry[${idx}]`, label: `Query:${q.name}`, value: `${String(q.value).slice(0, 8)}...` });
    }
    const reqText = e.request?.postData?.text || '';
    if (reqText && SECRET_BODY_RE.test(reqText)) {
      findings.push({ severity: 'HIGH', where: `entry[${idx}].postData`, label: 'SecretPattern', value: 'Secret/JWT/token pattern matched' });
    }
    const resText = e.response?.content?.text || '';
    if (resText && SECRET_BODY_RE.test(resText)) {
      findings.push({ severity: 'HIGH', where: `entry[${idx}].response.content`, label: 'ResponseSecretPattern', value: 'Secret/JWT/token pattern matched' });
    }
  });
  return findings;
}

function scanBuffer(buf, fileName) {
  const ext = path.extname(fileName).toLowerCase();
  if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xd8) return scanJpeg(buf);
  if (buf.length >= 8 && buf.subarray(0, 8).equals(PNG_SIG)) return scanPng(buf);
  if (buf.length >= 4 && buf[0] === 0x50 && buf[1] === 0x4b) return scanOpenXml(buf);
  if (ext === '.har') return scanHar(buf);
  throw new Error(`Unsupported file format: ${fileName}`);
}

function runSelfTest() {
  const harBuf = Buffer.from(JSON.stringify({
    log: {
      entries: [{
        request: {
          headers: [{ name: 'Authorization', value: 'Bearer eyJhbGciOiJIUzI1NiJ9.eyJhIjoxfQ.demoSig' }],
          cookies: [{ name: 'sid', value: 'demo123' }],
          queryString: [{ name: 'api_key', value: 'sk-test-demo1234567890abcdef' }],
          postData: { text: 'token=eyJhbGciOiJIUzI1NiJ9.eyJhIjoxfQ.demoSig' }
        },
        response: { headers: [{ name: 'Set-Cookie', value: 'sid=new123' }] }
      }]
    }
  }));
  const hits = scanBuffer(harBuf, 'self-test.har');
  const pngChunk = (type, data) => {
    const len = Buffer.alloc(4);
    len.writeUInt32BE(data.length, 0);
    const t = Buffer.from(type, 'ascii');
    const crc = Buffer.alloc(4);
    return Buffer.concat([len, t, data, crc]);
  };
  const pngBuf = Buffer.concat([PNG_SIG, pngChunk('tEXt', Buffer.from('parameters\0masterpiece')), pngChunk('IEND', Buffer.alloc(0))]);
  const pngHits = scanBuffer(pngBuf, 'self-test.png');
  if (hits.length < 4 || pngHits.length < 1) {
    throw new Error(`Self-test failed: harHits=${hits.length}, pngHits=${pngHits.length}`);
  }
  console.log(`SELF-TEST PASS: harHits=${hits.length}, pngHits=${pngHits.length}`);
}

const args = process.argv.slice(2);
if (args.includes('--self-test')) {
  runSelfTest();
} else if (args.length === 0 || args.includes('--help')) {
  console.log('Usage: node docx-xray-cli.mjs <file> | --self-test');
  console.log('Web X-Ray & one-click scrubber: https://xiaofuqi.me/xray/');
} else {
  const target = path.resolve(args[0]);
  const buf = fs.readFileSync(target);
  const findings = scanBuffer(buf, target);
  if (findings.length === 0) {
    console.log(`[CLEAN] No hidden metadata findings in ${path.basename(target)}`);
  } else {
    console.log(`[WARN] ${findings.length} finding(s) in ${path.basename(target)}:`);
    for (const f of findings) console.log(`  - [${f.severity}] ${f.where} ${f.label}: ${f.value}`);
    console.log('Scrub locally in browser (zero upload): https://xiaofuqi.me/xray/');
  }
}
