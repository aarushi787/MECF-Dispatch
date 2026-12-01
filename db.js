const { DatabaseSync } = require('node:sqlite');
const path = require('node:path');
const crypto = require('node:crypto');

// On Vercel the deployed bundle is read-only outside /tmp, and /tmp itself is wiped on every
// cold start, so this is a demo-only setup there: data resets whenever a new instance spins up.
const dbPath = process.env.VERCEL ? path.join('/tmp', 'mecf.sqlite') : path.join(__dirname, 'mecf.sqlite');
const db = new DatabaseSync(dbPath);
db.exec('PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL;');
db.exec(`
  CREATE TABLE IF NOT EXISTS equipment (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, category TEXT NOT NULL, serial TEXT NOT NULL UNIQUE,
    make TEXT NOT NULL DEFAULT '', model TEXT NOT NULL DEFAULT '', location TEXT NOT NULL,
    condition TEXT NOT NULL DEFAULT 'Good', status TEXT NOT NULL DEFAULT 'Available',
    custodian TEXT NOT NULL DEFAULT '—', updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
  CREATE TABLE IF NOT EXISTS requests (
    id TEXT PRIMARY KEY, equipment_id TEXT NOT NULL REFERENCES equipment(id), item TEXT NOT NULL,
    requester TEXT NOT NULL, department TEXT NOT NULL, destination TEXT NOT NULL, purpose TEXT NOT NULL DEFAULT '',
    from_date TEXT NOT NULL, due_date TEXT NOT NULL, original_due_date TEXT, status TEXT NOT NULL DEFAULT 'Requested',
    priority TEXT NOT NULL DEFAULT 'Normal', approval_json TEXT, dispatch_json TEXT, return_json TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
  CREATE TABLE IF NOT EXISTS extensions (
    id TEXT PRIMARY KEY, request_id TEXT NOT NULL REFERENCES requests(id), holder TEXT NOT NULL,
    reason TEXT NOT NULL, proposed_date TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'Pending',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
  CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT, entity_type TEXT NOT NULL, entity_id TEXT NOT NULL,
    action TEXT NOT NULL, old_value TEXT, new_value TEXT, actor TEXT NOT NULL DEFAULT 'Rahul Kumar',
    occurred_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE,
    department TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('Admin','Requester')),
    password_hash TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
  CREATE TABLE IF NOT EXISTS equipment_accessories (
    equipment_id TEXT NOT NULL REFERENCES equipment(id), name TEXT NOT NULL,
    PRIMARY KEY(equipment_id,name)
  );
`);

const addColumn = (table,name,definition) => { try { db.exec(`ALTER TABLE ${table} ADD COLUMN ${name} ${definition}`); } catch (error) { if (!String(error.message).includes('duplicate column')) throw error; } };
addColumn('requests','approval_json','TEXT');
addColumn('requests','return_initiated_at','TEXT');
addColumn('requests','escalation_level','INTEGER NOT NULL DEFAULT 0');
addColumn('requests','quantity','INTEGER NOT NULL DEFAULT 1');
addColumn('requests','quantity_returned','INTEGER NOT NULL DEFAULT 0');
addColumn('equipment','actual_quantity','INTEGER NOT NULL DEFAULT 1');
addColumn('equipment','source_sheet','TEXT');
addColumn('equipment','source_status','TEXT');
addColumn('equipment','source_quantity_text','TEXT');
addColumn('users','salt','TEXT');
addColumn('users','phone','TEXT');

const demoPasswords = { 'admin@mecf.org': 'MecfAdmin2026!', 'requester@mecf.org': 'MecfRequest2026!' };

const userCount = db.prepare('SELECT COUNT(*) AS n FROM users').get().n;
if (!userCount) {
  const insertUser = db.prepare('INSERT INTO users(id,name,email,department,role,password_hash,salt) VALUES(?,?,?,?,?,?,?)');
  for (const [id,name,email,department,role,password] of [
    ['USR-001','Rahul Kumar','admin@mecf.org','Administration','Admin','MecfAdmin2026!'],
    ['USR-002','Dr. Ananya Rao','requester@mecf.org','Emergency Response','Requester','MecfRequest2026!'],
  ]) {
    const salt = crypto.randomBytes(16).toString('hex');
    const hash = crypto.scryptSync(password, salt, 64).toString('hex');
    insertUser.run(id,name,email,department,role,hash,salt);
  }
}

// One-time migration: accounts created before per-user salts existed used a deterministic
// salt derived from their email, which is weak because it is fully predictable from source.
// Re-hash them with a fresh random salt using the known seed password for that account.
for (const row of db.prepare('SELECT id,email FROM users WHERE salt IS NULL').all()) {
  const password = demoPasswords[row.email.toLowerCase()];
  if (!password) continue;
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  db.prepare('UPDATE users SET password_hash=?, salt=? WHERE id=?').run(hash, salt, row.id);
}

const count = db.prepare('SELECT COUNT(*) AS n FROM equipment').get().n;
if (!count) {
  const equipment = [
    ['MECF-001','Portable X-ray Machine','Medical Equipment','XR-2024-0081','Siemens','Mobilett Elara Max','New Delhi HQ','Excellent','Available','—'],
    ['MECF-002','Digital Ultrasound System','Diagnostic','US-2023-0142','GE Healthcare','LOGIQ e','Jaipur Field Office','Good','Overdue','Dr. Priya Sharma'],
    ['MECF-003','Patient Monitor','Monitoring','PM-2024-0276','Philips','IntelliVue MX450','New Delhi HQ','Excellent','Available','—'],
    ['MECF-004','Defibrillator','Emergency','DF-2022-0038','ZOLL','R Series','New Delhi HQ','Good','Available','—'],
    ['MECF-005','Digital Camera Kit','Field Equipment','DC-2024-0063','Canon','EOS R6 Mark II','Jaipur Field Office','Excellent','Overdue','Amit Verma'],
    ['MECF-006','Portable Ventilator','Medical Equipment','VT-2023-0109','Dräger','Oxylog 3000+','New Delhi HQ','Good','Ready for Pickup','—'],
    ['MECF-007','Thermal Imaging Camera','Field Equipment','TI-2022-0055','FLIR','E8-XT','Mumbai Depot','Fair','Under Maintenance','—'],
    ['MECF-008','Portable ECG Machine','Diagnostic','EC-2025-0017','BPL','Cardiart 9108D','New Delhi HQ','Excellent','Available','—'],
    ['MECF-009','Oxygen Concentrator','Medical Equipment','OC-2024-0118','Philips','EverFlo','New Delhi HQ','Good','Approved','—'],
    ['MECF-010','Handheld Pulse Oximeter','Monitoring','PO-2023-0330','Masimo','Rad-5','New Delhi HQ','Good','Available','—'],
    ['MECF-011','Portable Suction Unit','Medical Equipment','SU-2021-0044','Laerdal','LSU 4000','New Delhi HQ','Fair','Damaged','—'],
  ];
  const ins = db.prepare('INSERT INTO equipment(id,name,category,serial,make,model,location,condition,status,custodian) VALUES(?,?,?,?,?,?,?,?,?,?)');
  for (const row of equipment) ins.run(...row);
  const reqs = [
    ['REQ-2026-042','MECF-001','Portable X-ray Machine','Dr. Ananya Rao','Emergency Response','Lucknow Medical Camp','Rural health screening camp','2026-11-18','2026-11-24','Requested','High'],
    ['REQ-2026-041','MECF-002','Digital Ultrasound System','Dr. Priya Sharma','Clinical Services','Jaipur Field Office','Mobile diagnostic outreach','2026-11-10','2026-11-14','Overdue','Urgent'],
    ['REQ-2026-040','MECF-006','Portable Ventilator','Vikram Singh','Medical Logistics','Pune Emergency Unit','Emergency preparedness deployment','2026-11-17','2026-11-22','Ready for Pickup','Normal'],
    ['REQ-2026-039','MECF-009','Oxygen Concentrator','Neha Kapoor','Community Health','Bhopal District Hospital','Respiratory care programme','2026-11-19','2026-11-26','Approved','Normal'],
    ['REQ-2026-038','MECF-005','Digital Camera Kit','Amit Verma','Field Operations','Jaipur Field Office','Documentation and assessment','2026-11-05','2026-11-12','Overdue','High'],
  ];
  const ri = db.prepare('INSERT INTO requests(id,equipment_id,item,requester,department,destination,purpose,from_date,due_date,status,priority) VALUES(?,?,?,?,?,?,?,?,?,?,?)');
  for (const row of reqs) ri.run(...row);
  const ext = db.prepare('INSERT INTO extensions(id,request_id,holder,reason,proposed_date) VALUES(?,?,?,?,?)');
  ext.run('EXT-018','REQ-2026-041','Dr. Priya Sharma','Extended patient monitoring required','2026-11-20');
  ext.run('EXT-017','REQ-2026-038','Amit Verma','Field assessment delayed due to weather','2026-11-18');
}

function audit(entityType, entityId, action, oldValue, newValue) {
  db.prepare('INSERT INTO audit_log(entity_type,entity_id,action,old_value,new_value) VALUES(?,?,?,?,?)')
    .run(entityType, entityId, action, oldValue == null ? null : JSON.stringify(oldValue), newValue == null ? null : JSON.stringify(newValue));
}

module.exports = { db, audit };
