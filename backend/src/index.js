'use strict';
const express = require('express');
const cors = require('cors');
const Database = require('better-sqlite3');
const path = require('path');
const fs = require('fs');

const app = express();
app.use(cors());
app.use(express.json());

const DB_PATH = path.join('/app/data', 'permissions.db');
const db = new Database(DB_PATH);

// Init schema
db.exec(`
CREATE TABLE IF NOT EXISTS agents (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT UNIQUE NOT NULL,
  displayName TEXT NOT NULL,
  layer TEXT NOT NULL DEFAULT 'L2',
  domain TEXT DEFAULT 'general',
  model TEXT DEFAULT '',
  active INTEGER DEFAULT 1,
  createdAt TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS permissions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  agentName TEXT NOT NULL,
  capability TEXT NOT NULL,
  scope TEXT DEFAULT '*',
  granted INTEGER DEFAULT 1,
  reason TEXT DEFAULT '',
  grantedBy TEXT DEFAULT 'system',
  grantedAt TEXT DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_perm_agent ON permissions(agentName);
CREATE INDEX IF NOT EXISTS idx_perm_cap ON permissions(capability);

CREATE TABLE IF NOT EXISTS policy_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  timestamp TEXT DEFAULT (datetime('now')),
  agentName TEXT NOT NULL,
  capability TEXT NOT NULL,
  scope TEXT DEFAULT '',
  action TEXT NOT NULL,
  reason TEXT DEFAULT '',
  checkedBy TEXT DEFAULT ''
);
`);

// ─── Health ───────────────────────────────────────────────────────────────────
app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', timestamp: new Date().toISOString() });
});

// ─── Agents ───────────────────────────────────────────────────────────────────
app.get('/api/agents', (req, res) => {
  const { layer, domain } = req.query;
  let sql = 'SELECT * FROM agents WHERE 1=1';
  const params = [];
  if (layer) { sql += ' AND layer = ?'; params.push(layer); }
  if (domain) { sql += ' AND domain = ?'; params.push(domain); }
  sql += ' ORDER BY layer, name';
  res.json(db.prepare(sql).all(...params));
});

app.get('/api/agents/:name', (req, res) => {
  const agent = db.prepare('SELECT * FROM agents WHERE name = ?').get(req.params.name);
  if (!agent) return res.status(404).json({ error: 'Agent not found' });
  const perms = db.prepare('SELECT * FROM permissions WHERE agentName = ? ORDER BY capability, scope').all(req.params.name);
  res.json({ ...agent, permissions: perms });
});

app.post('/api/agents', (req, res) => {
  const { name, displayName, layer = 'L2', domain = 'general', model = '' } = req.body;
  if (!name || !displayName) return res.status(400).json({ error: 'name and displayName required' });
  try {
    const stmt = db.prepare('INSERT INTO agents (name, displayName, layer, domain, model) VALUES (?, ?, ?, ?, ?)');
    const result = stmt.run(name, displayName, layer, domain, model);
    res.status(201).json({ id: result.lastInsertRowid, name, displayName, layer, domain, model });
  } catch (e) {
    res.status(409).json({ error: 'Agent already exists' });
  }
});

app.put('/api/agents/:name', (req, res) => {
  const { displayName, layer, domain, model, active } = req.body;
  const agent = db.prepare('SELECT * FROM agents WHERE name = ?').get(req.params.name);
  if (!agent) return res.status(404).json({ error: 'Agent not found' });
  const stmt = db.prepare(`UPDATE agents SET
    displayName = COALESCE(?, displayName),
    layer = COALESCE(?, layer),
    domain = COALESCE(?, domain),
    model = COALESCE(?, model),
    active = COALESCE(?, active)
    WHERE name = ?`);
  stmt.run(displayName || null, layer || null, domain || null, model !== undefined ? model : null, active !== undefined ? active : null, req.params.name);
  res.json(db.prepare('SELECT * FROM agents WHERE name = ?').get(req.params.name));
});

// ─── Permissions ──────────────────────────────────────────────────────────────
app.get('/api/permissions', (req, res) => {
  const { agent, capability, scope } = req.query;
  let sql = 'SELECT * FROM permissions WHERE 1=1';
  const params = [];
  if (agent) { sql += ' AND agentName = ?'; params.push(agent); }
  if (capability) { sql += ' AND capability = ?'; params.push(capability); }
  if (scope) { sql += ' AND scope = ?'; params.push(scope); }
  sql += ' ORDER BY agentName, capability';
  res.json(db.prepare(sql).all(...params));
});

app.get('/api/permissions/check', (req, res) => {
  const { agent, capability, scope = '*' } = req.query;
  if (!agent || !capability) return res.status(400).json({ error: 'agent and capability required' });
  // Check exact scope OR wildcard
  const perm = db.prepare(`SELECT * FROM permissions WHERE agentName = ? AND capability = ? AND (scope = ? OR scope = '*') AND granted = 1 LIMIT 1`)
    .get(agent, capability, scope);
  const allowed = !!perm;
  // Log the check
  db.prepare(`INSERT INTO policy_log (agentName, capability, scope, action, reason, checkedBy) VALUES (?, ?, ?, ?, ?, ?)`)
    .run(agent, capability, scope, allowed ? 'checked' : 'denied', allowed ? 'permission exists' : 'no matching permission', 'api');
  res.json({ allowed, agent, capability, scope, permissionId: perm?.id || null });
});

app.post('/api/permissions', (req, res) => {
  const { agentName, capability, scope = '*', reason = '', grantedBy = 'system' } = req.body;
  if (!agentName || !capability) return res.status(400).json({ error: 'agentName and capability required' });
  // Check if already exists
  const existing = db.prepare('SELECT * FROM permissions WHERE agentName = ? AND capability = ? AND scope = ?').get(agentName, capability, scope);
  if (existing) {
    if (!existing.granted) {
      db.prepare('UPDATE permissions SET granted = 1, reason = ?, grantedBy = ?, grantedAt = datetime(\'now\') WHERE id = ?').run(reason, grantedBy, existing.id);
    }
    const updated = db.prepare('SELECT * FROM permissions WHERE id = ?').get(existing.id);
    db.prepare('INSERT INTO policy_log (agentName, capability, scope, action, reason, checkedBy) VALUES (?, ?, ?, ?, ?, ?)').run(agentName, capability, scope, 'granted', reason, grantedBy);
    return res.json(updated);
  }
  const result = db.prepare('INSERT INTO permissions (agentName, capability, scope, granted, reason, grantedBy) VALUES (?, ?, ?, 1, ?, ?)').run(agentName, capability, scope, reason, grantedBy);
  db.prepare('INSERT INTO policy_log (agentName, capability, scope, action, reason, checkedBy) VALUES (?, ?, ?, ?, ?, ?)').run(agentName, capability, scope, 'granted', reason, grantedBy);
  res.status(201).json(db.prepare('SELECT * FROM permissions WHERE id = ?').get(result.lastInsertRowid));
});

app.delete('/api/permissions/:id', (req, res) => {
  const perm = db.prepare('SELECT * FROM permissions WHERE id = ?').get(req.params.id);
  if (!perm) return res.status(404).json({ error: 'Permission not found' });
  db.prepare('DELETE FROM permissions WHERE id = ?').run(req.params.id);
  db.prepare('INSERT INTO policy_log (agentName, capability, scope, action, reason, checkedBy) VALUES (?, ?, ?, ?, ?, ?)').run(perm.agentName, perm.capability, perm.scope, 'revoked', 'manual revoke', 'api');
  res.json({ success: true });
});

app.get('/api/permissions/matrix', (req, res) => {
  const { layer, domain } = req.query;
  let agentSql = 'SELECT * FROM agents WHERE active = 1';
  const agentParams = [];
  if (layer) { agentSql += ' AND layer = ?'; agentParams.push(layer); }
  if (domain) { agentSql += ' AND domain = ?'; agentParams.push(domain); }
  agentSql += ' ORDER BY layer, name';
  const agents = db.prepare(agentSql).all(...agentParams);
  const allPerms = db.prepare('SELECT * FROM permissions WHERE granted = 1').all();
  const capabilities = ['read', 'write', 'change', 'search', 'observe', 'approve', 'rollback', 'spawn'];
  const matrix = agents.map(agent => {
    const agentPerms = allPerms.filter(p => p.agentName === agent.name);
    const caps = {};
    capabilities.forEach(cap => {
      const matching = agentPerms.filter(p => p.capability === cap);
      caps[cap] = matching.length > 0 ? matching.map(p => p.scope) : null;
    });
    return { agent, capabilities: caps };
  });
  res.json({ capabilities, matrix });
});

// ─── Policy ───────────────────────────────────────────────────────────────────
app.get('/api/policy/log', (req, res) => {
  const { agent, action, limit = 50 } = req.query;
  let sql = 'SELECT * FROM policy_log WHERE 1=1';
  const params = [];
  if (agent) { sql += ' AND agentName = ?'; params.push(agent); }
  if (action) { sql += ' AND action = ?'; params.push(action); }
  sql += ' ORDER BY id DESC LIMIT ?';
  params.push(parseInt(limit));
  res.json(db.prepare(sql).all(...params));
});

app.get('/api/policy/stats', (req, res) => {
  const byAgent = db.prepare(`SELECT agentName, action, COUNT(*) as count FROM policy_log GROUP BY agentName, action ORDER BY agentName`).all();
  const byCapability = db.prepare(`SELECT capability, action, COUNT(*) as count FROM policy_log GROUP BY capability, action ORDER BY capability`).all();
  const totals = db.prepare(`SELECT action, COUNT(*) as count FROM policy_log GROUP BY action`).all();
  res.json({ byAgent, byCapability, totals });
});

// ─── Seed endpoint ────────────────────────────────────────────────────────────
app.post('/api/seed', (req, res) => {
  const seedAgents = [
    { name: 'dick', displayName: 'Dick', layer: 'L0', domain: 'general', model: 'claude-opus' },
    { name: 'mr.zhang', displayName: 'Mr. Zhang', layer: 'L1', domain: 'work', model: 'claude-sonnet' },
    { name: 'gordon', displayName: 'Gordon', layer: 'L1', domain: 'finance', model: 'claude-sonnet' },
    { name: 'wells', displayName: 'Wells', layer: 'L1', domain: 'health', model: 'claude-sonnet' },
    { name: 'nana', displayName: 'Nana', layer: 'L1', domain: 'home', model: 'claude-sonnet' },
    { name: 'oracle', displayName: 'Oracle', layer: 'L1', domain: 'intel', model: 'claude-sonnet' },
    { name: 'rex', displayName: 'Rex', layer: 'L1', domain: 'dev', model: 'claude-sonnet' },
    { name: 'neo', displayName: 'Neo', layer: 'L2', domain: 'dev', model: 'claude-haiku' },
    { name: 'pixel', displayName: 'Pixel', layer: 'L2', domain: 'dev', model: 'claude-haiku' },
    { name: 'crane', displayName: 'Crane', layer: 'L2', domain: 'dev', model: 'claude-haiku' },
    { name: 'max', displayName: 'Max', layer: 'L2', domain: 'general', model: 'claude-haiku' },
    { name: 'vita', displayName: 'Vita', layer: 'L2', domain: 'health', model: 'claude-haiku' },
    { name: 'felix', displayName: 'Felix', layer: 'L2', domain: 'finance', model: 'claude-haiku' },
    { name: 'atlas', displayName: 'Atlas', layer: 'L2', domain: 'general', model: 'claude-haiku' },
    { name: 'grace', displayName: 'Grace', layer: 'L2', domain: 'work', model: 'claude-haiku' },
    { name: 'haven', displayName: 'Haven', layer: 'L2', domain: 'home', model: 'claude-haiku' },
    { name: 'reed', displayName: 'Reed', layer: 'L2', domain: 'intel', model: 'claude-haiku' },
    { name: 'marcus', displayName: 'Marcus', layer: 'L2', domain: 'general', model: 'claude-haiku' },
    { name: 'spark', displayName: 'Spark', layer: 'L2', domain: 'dev', model: 'claude-haiku' },
    { name: 'roger', displayName: 'Roger', layer: 'L2', domain: 'general', model: 'claude-haiku' },
    { name: 'jerk', displayName: 'Jerk', layer: 'L2', domain: 'general', model: 'claude-haiku' },
    { name: 'yangmao', displayName: 'Yangmao', layer: 'L2', domain: 'general', model: 'claude-haiku' },
    { name: 'morgan', displayName: 'Morgan', layer: 'L2', domain: 'finance', model: 'claude-haiku' },
    { name: 'vance', displayName: 'Vance', layer: 'L2', domain: 'work', model: 'claude-haiku' },
    { name: 'lex', displayName: 'Lex', layer: 'L2', domain: 'intel', model: 'claude-haiku' },
    { name: 'vera', displayName: 'Vera', layer: 'L2', domain: 'home', model: 'claude-haiku' },
    { name: 'sage', displayName: 'Sage', layer: 'L2', domain: 'dev', model: 'claude-haiku' },
    { name: 'quinn', displayName: 'Quinn', layer: 'L3', domain: 'general', model: 'claude-sonnet' },
    { name: 'sentry', displayName: 'Sentry', layer: 'L3', domain: 'general', model: 'claude-sonnet' }
  ];

  const insertAgent = db.prepare('INSERT OR IGNORE INTO agents (name, displayName, layer, domain, model) VALUES (?, ?, ?, ?, ?)');
  const insertPerm = db.prepare('INSERT OR IGNORE INTO permissions (agentName, capability, scope, granted, reason, grantedBy) VALUES (?, ?, ?, 1, ?, ?)');
  const ALL_CAPS = ['read', 'write', 'change', 'search', 'observe', 'approve', 'rollback', 'spawn'];

  db.transaction(() => {
    seedAgents.forEach(a => insertAgent.run(a.name, a.displayName, a.layer, a.domain, a.model));

    // L0: ALL capabilities on ALL scopes
    ALL_CAPS.forEach(cap => insertPerm.run('dick', cap, '*', 'L0 router — full access', 'system'));

    // L1: read, write, change, search, observe on domain; spawn workers
    ['mr.zhang', 'gordon', 'wells', 'nana', 'oracle', 'rex'].forEach(name => {
      ['read', 'write', 'change', 'search', 'observe'].forEach(cap => insertPerm.run(name, cap, '*', 'L1 lead — domain access', 'system'));
      insertPerm.run(name, 'spawn', '*', 'L1 lead — can spawn workers', 'system');
    });

    // L2: read, write on assigned apps (use '*' as default)
    const l2agents = ['neo', 'pixel', 'crane', 'max', 'vita', 'felix', 'atlas', 'grace', 'haven', 'reed', 'marcus', 'spark', 'roger', 'jerk', 'yangmao', 'morgan', 'vance', 'lex', 'vera', 'sage'];
    l2agents.forEach(name => {
      ['read', 'write'].forEach(cap => insertPerm.run(name, cap, '*', 'L2 worker — default access', 'system'));
    });

    // L3: observe, approve, read on ALL
    ['quinn', 'sentry'].forEach(name => {
      ['observe', 'approve', 'read'].forEach(cap => insertPerm.run(name, cap, '*', 'L3 guardian — oversight access', 'system'));
    });

    // Domain-specific
    ['wealthlog', 'benefitstracker', 'taxbox'].forEach(scope => insertPerm.run('gordon', 'write', scope, 'finance domain specific', 'system'));
    ['healthhub', 'meallog', 'sleeplog', 'cpapdashboard'].forEach(scope => insertPerm.run('wells', 'write', scope, 'health domain specific', 'system'));
    ['familyhub', 'homebase', 'petlog'].forEach(scope => insertPerm.run('nana', 'write', scope, 'home domain specific', 'system'));
    ['intelfeed', 'knowledgebase'].forEach(scope => insertPerm.run('oracle', 'read', scope, 'intel domain specific', 'system'));
    insertPerm.run('oracle', 'search', '*', 'oracle — search all', 'system');
    insertPerm.run('rex', 'write', '*', 'rex — dev deployer write all', 'system');
    insertPerm.run('quinn', 'observe', '*', 'quinn — observe all', 'system');
    insertPerm.run('quinn', 'approve', '*', 'quinn — approve all tickets', 'system');

    // Log seed event
    db.prepare('INSERT INTO policy_log (agentName, capability, scope, action, reason, checkedBy) VALUES (?, ?, ?, ?, ?, ?)').run('system', 'all', '*', 'granted', 'initial seed', 'seed');
  })();

  res.json({ success: true, agents: seedAgents.length, message: 'Seed complete' });
});

const PORT = process.env.PORT || 3079;
app.listen(PORT, () => console.log(`AgentPermissions backend running on :${PORT}`));
