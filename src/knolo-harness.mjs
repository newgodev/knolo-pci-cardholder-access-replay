// Offline @knolo/box, @knolo/mcp stdio JSON-RPC, and @knolo/cli harness
// for knolo-pci-cardholder-access-replay.
// Apache-2.0.
import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { checkKnowledgePublishV5, mountKnowledgeImageV5 } from '@knolo/core';
import { sha256Hex } from './rules.mjs';

const execFileAsync = promisify(execFile);

export const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const KNOLO_BOX_BIN = path.join(ROOT_DIR, 'node_modules', '@knolo', 'box', 'bin', 'knolo-box.mjs');
export const KNOLO_CLI_BIN = path.join(ROOT_DIR, 'node_modules', '@knolo', 'cli', 'bin', 'knolo.mjs');
export const KNOLO_MCP_BIN = path.join(ROOT_DIR, 'node_modules', '@knolo', 'mcp', 'bin', 'knolo-mcp.mjs');

export async function runNode(scriptPath, args, cwd = ROOT_DIR, envOverride = null) {
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [scriptPath, ...args], {
      cwd,
      env: envOverride ? { ...process.env, ...envOverride } : process.env,
      maxBuffer: 16 * 1024 * 1024,
      windowsHide: true,
    });
    return { ok: true, code: 0, stdout, stderr };
  } catch (error) {
    return {
      ok: false,
      code: typeof error.code === 'number' ? error.code : 1,
      stdout: error.stdout ?? '',
      stderr: error.stderr ?? error.message ?? '',
    };
  }
}

export async function buildAndExportEdition({ notesDir, editionKey, expectedChunkCount, workDir }) {
  const edWork = path.join(workDir, `build-${editionKey}`);
  const grokHome = path.join(edWork, 'grok');
  const boxOutput = path.join(edWork, 'box');
  const exportDir = path.join(edWork, 'export');
  await mkdir(grokHome, { recursive: true });

  const boxConfigPath = path.join(edWork, 'box.config.json');
  const boxConfig = {
    grokHome,
    output: boxOutput,
    agentId: 'pci-cde-access-verifier',
    agents: ['pci-cde-access-verifier'],
    scopes: {
      files: { roots: [notesDir] },
      skills: { roots: [] },
      memory: { roots: [] },
      transcripts: { roots: [] },
    },
  };
  await writeFile(boxConfigPath, `${JSON.stringify(boxConfig, null, 2)}\n`, 'utf8');

  const env = { GROK_HOME: grokHome };
  const buildRes = await runNode(KNOLO_BOX_BIN, ['build', '--config', boxConfigPath], edWork, env);
  if (!buildRes.ok) throw new Error(`knolo-box build (${editionKey}) failed: ${buildRes.stderr || buildRes.stdout}`);

  const strictVerifyRes = await runNode(KNOLO_BOX_BIN, ['verify', '--config', boxConfigPath, '--strict'], edWork, env);
  if (!strictVerifyRes.ok) throw new Error(`knolo-box verify (${editionKey}) failed: ${strictVerifyRes.stderr || strictVerifyRes.stdout}`);

  const exportRes = await runNode(KNOLO_BOX_BIN, ['export', '--config', boxConfigPath, '--out', exportDir, '--license', 'Apache-2.0'], edWork, env);
  if (!exportRes.ok) throw new Error(`knolo-box export (${editionKey}) failed: ${exportRes.stderr || exportRes.stdout}`);

  const exportReport = JSON.parse(await readFile(path.join(exportDir, 'export-report.json'), 'utf8'));
  assert.equal(exportReport.ok, true);
  assert.equal(exportReport.license, 'Apache-2.0');
  assert.deepEqual(exportReport.findings, []);
  assert.deepEqual(exportReport.overrides, []);
  assert.equal(exportReport.images.length, 1);
  assert.equal(exportReport.images[0].scope, 'files');

  const exportedPackPath = path.join(exportDir, 'files.v5');
  const bytes = await readFile(exportedPackPath);
  const sha256 = sha256Hex(bytes);
  const mounted = mountKnowledgeImageV5(bytes);
  const policyJson = await readFile(path.join(boxOutput, 'policy.json'), 'utf8');

  const publishReport = checkKnowledgePublishV5(bytes, { license: 'Apache-2.0', allowPrivate: false });
  assert.equal(publishReport.ok, true);
  assert.deepEqual(publishReport.findings, []);
  assert.deepEqual(publishReport.scopes, ['files']);
  assert.equal(sha256, exportReport.images[0].sha256);
  assert.equal(mounted.stateRoot, exportReport.images[0].stateRoot);
  if (typeof expectedChunkCount === 'number') {
    assert.equal(mounted.objects.length, expectedChunkCount, `${editionKey}: expected ${expectedChunkCount} chunks, got ${mounted.objects.length}`);
  }

  return { editionKey, exportedPackPath, bytes, sha256, stateRoot: mounted.stateRoot, chunks: mounted.objects.length, policyJson, exportReport, publishReport };
}

export class StdioMcpClient {
  constructor(configPath) {
    this.child = spawn(process.execPath, [KNOLO_MCP_BIN, '--config', configPath], { stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true });
    this.nextId = 1;
    this.pending = new Map();
    this.buffer = '';
    this.stderr = '';

    this.child.stdout.setEncoding('utf8');
    this.child.stdout.on('data', (chunk) => {
      this.buffer += chunk;
      let idx;
      while ((idx = this.buffer.indexOf('\n')) >= 0) {
        const line = this.buffer.slice(0, idx).trim();
        this.buffer = this.buffer.slice(idx + 1);
        if (!line) continue;
        let msg;
        try { msg = JSON.parse(line); } catch { continue; }
        if (msg.id !== undefined && this.pending.has(msg.id)) {
          const entry = this.pending.get(msg.id);
          this.pending.delete(msg.id);
          clearTimeout(entry.timer);
          if (msg.error) entry.reject(new Error(`MCP error ${msg.error.code}: ${msg.error.message}`));
          else entry.resolve(msg.result);
        }
      }
    });
    this.child.stdin.on('error', () => {});
    this.child.stderr.setEncoding('utf8');
    this.child.stderr.on('data', (chunk) => { this.stderr += chunk; });
    this.child.on('error', (error) => {
      for (const [, entry] of this.pending) { clearTimeout(entry.timer); entry.reject(error); }
      this.pending.clear();
    });
    this.child.on('exit', (code) => {
      for (const [, entry] of this.pending) { clearTimeout(entry.timer); entry.reject(new Error(`knolo-mcp exited ${code}: ${this.stderr}`)); }
      this.pending.clear();
    });
  }

  request(method, params = {}, timeoutMs = 20_000) {
    if (this.child.exitCode !== null) return Promise.reject(new Error(`knolo-mcp exited ${this.child.exitCode}`));
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => { this.pending.delete(id); reject(new Error(`MCP timeout on ${method}`)); }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      this.child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
    });
  }

  notify(method, params = {}) {
    this.child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method, params })}\n`);
  }

  async callTool(name, args = {}) {
    const result = await this.request('tools/call', { name, arguments: args });
    if (result?.isError) throw new Error(`MCP tool ${name} error: ${(result.content ?? []).map((c) => c.text).join('\n')}`);
    const text = result?.content?.find((c) => c.type === 'text')?.text;
    assert.ok(typeof text === 'string' && text.length > 0, `MCP tool ${name} returned empty content`);
    return JSON.parse(text);
  }

  async close() {
    if (this.child.exitCode !== null) return;
    await new Promise((resolve) => {
      const killer = setTimeout(() => { try { this.child.kill(); } catch {} resolve(); }, 3000);
      this.child.once('exit', () => { clearTimeout(killer); resolve(); });
      try { this.child.stdin.end(); } catch {}
    });
  }
}

export async function cliReceiptVerify(bundlePath, packPath) {
  const res = await runNode(KNOLO_CLI_BIN, ['receipt', 'verify', bundlePath, '--pack', packPath]);
  let json = null;
  try { json = JSON.parse(res.stdout); } catch { json = null; }
  return { ...res, json };
}

export async function cliReceiptCite(bundlePath, packPath) {
  const res = await runNode(KNOLO_CLI_BIN, ['receipt', 'cite', bundlePath, '--pack', packPath]);
  let json = null;
  try { json = JSON.parse(res.stdout); } catch { json = null; }
  return { ...res, json };
}

export async function cliReceiptExport({ receiptId, mcpConfigPath, outPath, redact = true }) {
  const args = ['receipt', 'export', receiptId, '--config', mcpConfigPath, '--out', outPath];
  if (redact) args.push('--redact');
  return runNode(KNOLO_CLI_BIN, args);
}
