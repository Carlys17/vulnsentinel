#!/usr/bin/env node
/**
 * vulnsentinel-cli — scan a Base contract for vulnerabilities.
 * Standalone Node CLI that calls the VulnSentinel public API.
 *
 * Usage:
 *   vulnsentinel scan 0xADDR
 *   vulnsentinel scan 0xADDR --json
 *   VULNSENTINEL_API=https://carly17.my.id/vulnsentinel/api/v1 vulnsentinel scan 0xADDR
 */
const https = require('https');
const http = require('http');

const API = process.env.VULNSENTINEL_API || 'https://carly17.my.id/vulnsentinel/api/v1';

function request(path, method, body) {
  return new Promise((resolve, reject) => {
    const url = new URL(API + path);
    const lib = url.protocol === 'https:' ? https : http;
    const data = body ? JSON.stringify(body) : null;
    const req = lib.request(url, {
      method,
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': data ? Buffer.byteLength(data) : 0,
      },
    }, (res) => {
      let buf = '';
      res.on('data', (c) => (buf += c));
      res.on('end', () => {
        try {
          const j = JSON.parse(buf);
          if (res.statusCode >= 400) return reject(new Error(j.detail || j.error || `HTTP ${res.statusCode}`));
          resolve(j);
        } catch (e) {
          reject(new Error(`Invalid response: ${buf.slice(0, 200)}`));
        }
      });
    });
    req.on('error', reject);
    if (data) req.write(data);
    req.end();
  });
}

function riskColor(r) {
  if (r < 0.3) return '\x1b[32m'; // green
  if (r < 0.6) return '\x1b[33m'; // yellow
  return '\x1b[31m'; // red
}

async function main() {
  const [cmd = 'scan', addr = ''] = process.argv.slice(2);
  const wantJson = process.argv.includes('--json');

  if (cmd !== 'scan' || !/^0x[a-fA-F0-9]{40}$/.test(addr)) {
    console.error('Usage: vulnsentinel scan 0xADDR [--json]');
    process.exit(2);
  }

  try {
    const res = await request('/scan', 'POST', { address: addr, chain_id: 8453 });
    if (wantJson) {
      console.log(JSON.stringify(res, null, 2));
      process.exit(res.risk_score >= 0.6 ? 1 : 0); // fail CI on high risk
    }
    const rs = res.risk_score || 0;
    const sc = res.severity_counts || {};
    console.log(`${riskColor(rs)}VULNSENTINEL${'\x1b[0m'} ${addr}`);
    console.log(`  Risk:      ${riskColor(rs)}${rs.toFixed(2)}${'\x1b[0m'} (${res.rating})`);
    console.log(`  Severity:  High ${sc.high||0} / Med ${sc.medium||0} / Low ${sc.low||0}`);
    console.log(`  Findings:  ${(res.findings||[]).length}`);
    console.log(`  Summary:   ${(res.summary||'').slice(0,200)}`);
    if (rs >= 0.6) {
      console.log('\n\x1b[31m⛔ HIGH RISK — contract needs review before deploy\x1b[0m');
      process.exit(1);
    }
    console.log('\n\x1b[32m✓ Contract passed security scan\x1b[0m');
  } catch (e) {
    console.error('Error:', e.message);
    process.exit(1);
  }
}

main();