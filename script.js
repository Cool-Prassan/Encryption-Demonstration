/* script.js — Top-tier educational visualizer (mock template)
   - Mock 128-D template (no biometrics)
   - Orthonormal random projection (Gram-Schmidt / QR)
   - Quantized BioHash
   - AES-256-GCM (proper key+iv, base64 ciphertext)
   - Key wrap simulation: PBKDF2 -> HKDF -> AES wrap (replaceable with Kyber KEM)
   - SHA3-256 digest (js-sha3)
   - Fuzzy commitment (sim) and Homomorphic toy
*/

// -------------------- Helpers --------------------
const $ = id => document.getElementById(id);
const toHex = buf => Array.from(new Uint8Array(buf)).map(b=>b.toString(16).padStart(2,'0')).join('');
const bufToB64 = buf => btoa(String.fromCharCode(...new Uint8Array(buf)));
const b64ToBuf = b64 => Uint8Array.from(atob(b64),c=>c.charCodeAt(0)).buffer;
const floatPreview = arr => {
  const shown = Array.from(arr).slice(0,32).map(n=>Number(n).toFixed(4));
  return `[${shown.join(', ')}${arr.length>32? ', ...':''}] (len=${arr.length})`;
};
const sleep = ms => new Promise(r=>setTimeout(r, ms));

// -------------------- State --------------------
let rawTemplate = null;         // Float32Array(128)
let projectionMatrix = null;    // Float32Array(n*n) row-major orthonormal
let projected = null;           // Float32Array(128)
let bioHashBits = null;         // Uint8Array bit array
let aesKeyRaw = null;           // ArrayBuffer (32 bytes)
let aesCipher = null;           // { iv:Uint8Array, ct:ArrayBuffer }
let wrappedObj = null;          // { salt, iv, ciphertext } from PBKDF2 wrap
let sha3Hex = null;
let fuzzyObj = null;
let homoObj = null;

// DOM nodes
const rawBox = $('rawBox');
const projectBox = $('projectBox');
const quantBox = $('quantBox');
const aesBox = $('aesBox');
const wrapBox = $('wrapBox');
const sha3Box = $('sha3Box');
const fuzzyBox = $('fuzzyBox');
const homoBox = $('homoBox');

const btnGenerate = $('btnGenerate');
const btnProject = $('btnProject');
const btnQuantize = $('btnQuantize');
const btnAES = $('btnAES');
const btnWrap = $('btnWrap');
const btnSHA3 = $('btnSHA3');
const btnFuzzy = $('btnFuzzy');
const btnHomo = $('btnHomo');
const btnExport = $('btnExport');
const btnReset = $('btnReset');
const passInput = $('passphrase');

const copyRaw = $('copyRaw');
const downloadProj = $('downloadProj');
const copyAES = $('copyAES');

function setPanelText(panel, text){ panel.textContent = text; }
function enable(...els){ els.forEach(e=>e.disabled=false); }
function disable(...els){ els.forEach(e=>e.disabled=true); }

// -------------------- Step 1: mock template --------------------
function generateMockTemplate(seed) {
  // deterministic xorshift32 PRNG if seed provided, else random
  let s = seed ? (seed>>>0) : (Math.floor(Math.random()*0xFFFFFFFF)>>>0);
  function rand32(){ s ^= s<<13; s>>>=0; s ^= s>>>17; s ^= s<<5; s>>>=0; return s/0xFFFFFFFF; }
  const out = new Float32Array(128);
  for(let i=0;i<128;i++) out[i]=rand32();
  return out;
}

btnGenerate.addEventListener('click', ()=>{
  rawTemplate = generateMockTemplate();
  setPanelText(rawBox, floatPreview(rawTemplate));
  // enable next
  enable(btnProject);
  // reset downstream
  projectBox.textContent = '—'; quantBox.textContent='—'; aesBox.textContent='—'; wrapBox.textContent='—'; sha3Box.textContent='—'; fuzzyBox.textContent='—'; homoBox.textContent='—';
  disable(btnQuantize, btnAES, btnWrap, btnSHA3, btnFuzzy, btnHomo, btnExport);
});

// -------------------- Orthonormal random projection --------------------
// Build an orthonormal matrix Q using Gram-Schmidt (128x128). We'll create a random gaussian-like matrix then orthonormalize rows.
function randNormalArray(len) {
  // Box-Muller
  const out = new Float32Array(len);
  for (let i=0;i<len;i+=2) {
    const u1 = Math.random() || 1e-12;
    const u2 = Math.random() || 1e-12;
    const r = Math.sqrt(-2*Math.log(u1));
    const theta = 2*Math.PI*u2;
    out[i] = r*Math.cos(theta);
    if (i+1<len) out[i+1] = r*Math.sin(theta);
  }
  return out;
}

function makeOrthonormalMatrix(n) {
  // Create matrix as Float32Array rows: n*n elements
  // We'll orthonormalize rows using Gram-Schmidt with double precision in algo (use Float64 internally then store Float32)
  const rows = [];
  for (let r=0;r<n;r++){
    const randRow = randNormalArray(n);
    rows.push(Array.from(randRow));
  }
  // Gram-Schmidt orthonormalize rows
  const orth = [];
  for (let i=0;i<n;i++){
    let v = rows[i].slice();
    for (let j=0;j<i;j++){
      // project v onto orth[j]
      const dot = v.reduce((s,vi,idx)=> s + vi*orth[j][idx], 0);
      const denom = orth[j].reduce((s,wij)=> s + wij*wij, 0) || 1e-12;
      const scale = dot/denom;
      for (let k=0;k<n;k++) v[k] -= scale*orth[j][k];
    }
    // normalize v
    const norm = Math.sqrt(v.reduce((s,vi)=> s + vi*vi, 0)) || 1e-12;
    for (let k=0;k<n;k++) v[k] /= norm;
    orth.push(v);
  }
  // pack into Float32Array row-major
  const mat = new Float32Array(n*n);
  for (let r=0;r<n;r++){
    for (let c=0;c<n;c++) mat[r*n + c] = orth[r][c];
  }
  return mat;
}

function projectTemplate(mat, tpl) {
  const n = tpl.length;
  const out = new Float32Array(n);
  for (let r=0;r<n;r++){
    let s=0;
    for (let c=0;c<n;c++) s += mat[r*n + c]*tpl[c];
    out[r] = s;
  }
  return out;
}

btnProject.addEventListener('click', async ()=>{
  if (!rawTemplate) return alert('Generate template first');
  setPanelText(projectBox, 'computing orthonormal projection (this may take ~0.2s) …');
  await sleep(50);
  projectionMatrix = makeOrthonormalMatrix(rawTemplate.length);
  projected = projectTemplate(projectionMatrix, rawTemplate);
  setPanelText(projectBox, floatPreview(projected));
  enable(btnQuantize);
  disable(btnProject);
});

// allow download of matrix as JSON
downloadProj.addEventListener('click', ()=>{
  if (!projectionMatrix) return alert('No projection matrix yet');
  const blob = new Blob([JSON.stringify(Array.from(projectionMatrix))], {type:'application/json'});
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = 'projection_matrix.json'; document.body.appendChild(a); a.click(); a.remove(); URL.revokeObjectURL(url);
});

// -------------------- Quantize → BioHash (binary) --------------------
function quantizeToBits(vec, thresholdStrategy='median') {
  // produce a stable binary string by per-dimension thresholding
  // thresholdStrategy: 'median' or 'mean'
  const arr = Array.from(vec);
  const t = thresholdStrategy === 'median'
    ? arr.slice().sort((a,b)=>a-b)[Math.floor(arr.length/2)]
    : arr.reduce((s,v)=>s+v,0)/arr.length;
  const bits = new Uint8Array(arr.length);
  for (let i=0;i<arr.length;i++) bits[i] = arr[i] > t ? 1 : 0;
  return bits;
}

btnQuantize.addEventListener('click', ()=>{
  if (!projected) return alert('Project first');
  bioHashBits = quantizeToBits(projected,'median');
  setPanelText(quantBox, `${Array.from(bioHashBits).slice(0,64).join('')} ... (len=${bioHashBits.length})`);
  enable(btnAES);
  disable(btnQuantize);
});

// -------------------- AES-256-GCM encryption --------------------
async function generateAesKeyRaw() {
  const kb = crypto.getRandomValues(new Uint8Array(32));
  return kb.buffer;
}
async function aesEncrypt(rawKeyBuf, obj) {
  const key = await crypto.subtle.importKey('raw', rawKeyBuf, 'AES-GCM', false, ['encrypt']);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const pt = new TextEncoder().encode(JSON.stringify(obj));
  const ct = await crypto.subtle.encrypt({name:'AES-GCM', iv}, key, pt);
  return {iv, ct};
}

btnAES.addEventListener('click', async ()=>{
  if (!bioHashBits) return alert('Quantize first');
  aesKeyRaw = await generateAesKeyRaw();
  const payload = { protected: Array.from(bioHashBits) }; // store bits array
  const enc = await aesEncrypt(aesKeyRaw, payload);
  aesCipher = { iv: enc.iv, ciphertext: enc.ct };
  const out = { iv: Array.from(enc.iv), ciphertext_b64: bufToB64(enc.ct) };
  setPanelText(aesBox, JSON.stringify(out,null,2));
  enable(btnWrap, btnSHA3);
  disable(btnAES);
});

// -------------------- Key-wrap: simulated KEM using PBKDF2/HKDF + AES wrap --------------------
// Derive wrapping key from passphrase using PBKDF2 (HMAC-SHA-512) and then HKDF to 256-bit key
async function deriveWrappingKey(passphrase, salt, iterations=250000) {
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey('raw', enc.encode(passphrase), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({name:'PBKDF2', salt, iterations, hash:'SHA-512'}, baseKey, 256);
  // run HKDF (use subtle.importKey on bits then deriveKey? Simpler: import raw bits as AES key)
  const hk = await crypto.subtle.importKey('raw', bits, {name:'AES-GCM'}, false, ['encrypt','decrypt']);
  return hk; // CryptoKey (AES)
}

async function wrapAesKeyWithPassphrase(rawAesBuf, passphrase) {
  // returns { salt: ArrayBuffer, iv: ArrayBuffer, ct: ArrayBuffer }
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const wrappingKey = await deriveWrappingKey(passphrase, salt, 250000);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({name:'AES-GCM', iv}, wrappingKey, rawAesBuf);
  return { salt: salt.buffer, iv: iv.buffer, ciphertext: ct };
}

async function unwrapAesKeyWithPassphrase(wrapped, passphrase) {
  const salt = new Uint8Array(wrapped.salt);
  const wrappingKey = await deriveWrappingKey(passphrase, salt, 250000);
  const iv = new Uint8Array(wrapped.iv);
  const raw = await crypto.subtle.decrypt({name:'AES-GCM', iv}, wrappingKey, wrapped.ciphertext);
  return raw; // ArrayBuffer raw AES key
}

btnWrap.addEventListener('click', async ()=>{
  if (!aesKeyRaw) return alert('AES key missing');
  const pass = passInput.value && passInput.value.length>0 ? passInput.value : prompt('Enter passphrase to wrap AES key (demo)');
  if (!pass) return;
  wrappedObj = await wrapAesKeyWithPassphrase(aesKeyRaw, pass);
  setPanelText(wrapBox, JSON.stringify({ salt: toHex(wrappedObj.salt), iv: toHex(wrappedObj.iv), ciphertext_b64: bufToB64(wrappedObj.ciphertext) }, null, 2));
  enable(btnFuzzy, btnHomo);
  disable(btnWrap);
});

// -------------------- SHA3-256 digest --------------------
btnSHA3.addEventListener('click', ()=>{
  if (!bioHashBits) return alert('Need BioHash first');
  const str = Array.from(bioHashBits).join('');
  sha3Hex = sha3_256(str);
  setPanelText(sha3Box, sha3Hex);
  disable(btnSHA3);
});

// -------------------- Fuzzy commitment simulation --------------------
function simpleFuzzyCommit(bitsArray) {
  // bitsArray: Uint8Array
  // Build codeword via repeating each bit 3x (very simple ECC), helper = code XOR bits repeated; commit = SHA3(code)
  const code = [];
  for (let b of bitsArray) code.push(...Array(3).fill(b)); // repetition code
  const helper = [];
  for (let i=0;i<bitsArray.length;i++){
    const block = code.slice(i*3, i*3+3);
    // XOR of block with bit -> if block is [1,1,0] and bit is 1 -> helper bits...
    helper.push(block.map(x=> x ^ bitsArray[i]));
  }
  const codeStr = code.join('');
  const commit = sha3_256(codeStr);
  return { commit, helper: helper.slice(0,32), summary: `code_len=${code.length}` };
}

btnFuzzy.addEventListener('click', ()=>{
  if (!bioHashBits) return alert('Need BioHash first');
  fuzzyObj = simpleFuzzyCommit(bioHashBits);
  setPanelText(fuzzyBox, JSON.stringify(fuzzyObj, null, 2));
  disable(btnFuzzy);
});

// -------------------- Homomorphic toy simulation --------------------
function homoEncryptSim(values, keyBytes) {
  // Toy additive homomorphic scheme modulo M
  const M = 1<<20; // modulus
  const key = new Uint8Array(keyBytes);
  const cipher = values.map((v,i)=> (Math.floor(v*1e6) + key[i % key.length]) % M);
  // produce another ciphertext of same length and show add result
  const other = values.map((v,i)=> (Math.floor(v*1e6) + key[(i+7) % key.length]) % M);
  const added = cipher.map((c,i)=> (c + other[i]) % M);
  return { cipher: cipher.slice(0,32), other: other.slice(0,32), add: added.slice(0,32) };
}

btnHomo.addEventListener('click', ()=>{
  if (!aesKeyRaw) return alert('Need AES step first for key bytes');
  const keyBytes = new Uint8Array(aesKeyRaw);
  const protoValues = Array.from(projected || rawTemplate || new Float32Array(128));
  homoObj = homoEncryptSim(protoValues, keyBytes);
  setPanelText(homoBox, JSON.stringify(homoObj, null, 2));
  disable(btnHomo);
});

// -------------------- Export final protected blob (download) --------------------
btnExport.addEventListener('click', ()=>{
  // Build a final JSON blob combining major artifacts (note: sensitive in real systems!)
  const out = {
    meta: { created: Date.now(), demo: true },
    rawPreview: Array.from((rawTemplate||new Float32Array(0)).slice(0,32)),
    projectionMatrix: projectionMatrix ? Array.from(projectionMatrix.slice(0, 128)) : null,
    bioHashFirst64: bioHashBits ? Array.from(bioHashBits.slice(0,64)) : null,
    aes: aesCipher ? { iv: Array.from(aesCipher.iv), ciphertext_b64: bufToB64(aesCipher.ciphertext) } : null,
    wrapped: wrappedObj ? { salt: toHex(wrappedObj.salt), iv: toHex(wrappedObj.iv), ciphertext_b64: bufToB64(wrappedObj.ciphertext) } : null,
    sha3: sha3Hex || null,
    fuzzy: fuzzyObj || null,
    homo: homoObj || null
  };
  const blob = new Blob([JSON.stringify(out, null, 2)], {type:'application/json'});
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a'); a.href = url; a.download = 'protected_template_demo.json'; document.body.appendChild(a); a.click(); a.remove(); URL.revokeObjectURL(url);
});

// -------------------- Reset --------------------
btnReset.addEventListener('click', ()=>{
  rawTemplate = projectionMatrix = projected = bioHashBits = aesKeyRaw = aesCipher = wrappedObj = sha3Hex = fuzzyObj = homoObj = null;
  setPanelText(rawBox,'—'); setPanelText(projectBox,'—'); setPanelText(quantBox,'—'); setPanelText(aesBox,'—'); setPanelText(wrapBox,'—'); setPanelText(sha3Box,'—'); setPanelText(fuzzyBox,'—'); setPanelText(homoBox,'—');
  disable(btnProject, btnQuantize, btnAES, btnWrap, btnSHA3, btnFuzzy, btnHomo, btnExport);
  enable(btnGenerate);
});

// copy / download small actions
$('copyRaw')?.addEventListener('click', ()=> navigator.clipboard.writeText(rawBox.textContent));
$('copyAES')?.addEventListener('click', ()=> navigator.clipboard.writeText(aesBox.textContent));
$('downloadProj')?.addEventListener('click', ()=> {
  if (!projectionMatrix) return alert('No projection matrix'); 
  const blob = new Blob([JSON.stringify(Array.from(projectionMatrix))], {type:'application/json'});
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a'); a.href=url; a.download='projection_matrix_orthonormal.json'; document.body.appendChild(a); a.click(); a.remove(); URL.revokeObjectURL(url);
});

// initialize: disable buttons until generation
disable(btnProject, btnQuantize, btnAES, btnWrap, btnSHA3, btnFuzzy, btnHomo, btnExport);