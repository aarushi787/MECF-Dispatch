// Idempotently import rows previously extracted from only the workbook's T&M sheet.
// Source extraction writes tm-import.json temporarily; the source workbook remains untouched.
const fs = require('node:fs');
const { db } = require('./db');

const sourceFile = process.argv[2] || 'tm-import.json';
const rows = JSON.parse(fs.readFileSync(sourceFile, 'utf8'));
const insert = db.prepare(`INSERT OR IGNORE INTO equipment(
  id,name,category,serial,make,model,location,condition,status,custodian,
  actual_quantity,source_sheet,source_status,source_quantity_text
) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`);
const updateSourceQuantity = db.prepare("UPDATE equipment SET source_quantity_text=? WHERE serial=? AND source_sheet='T&M'");
let inserted = 0;
db.exec('BEGIN IMMEDIATE');
try {
  for (const item of rows) {
    const n = String(item.sheetRow - 3).padStart(3, '0');
    const status = item.sourceStatus === 'Operational'
      ? (item.quantity > 0 ? 'Available' : 'Do Not Dispatch')
      : 'Not Procured';
    const result = insert.run(
      `MECF-TM-${n}`, item.name, 'Test & Measurement', `TM-XLS-ROW-${item.sheetRow}`,
      '', '', 'T&M Laboratory', 'Good', status, '—', item.quantity, 'T&M', item.sourceStatus, item.rawQuantity||'',
    );
    inserted += Number(result.changes);
    updateSourceQuantity.run(item.rawQuantity||'',`TM-XLS-ROW-${item.sheetRow}`);
  }
  db.exec('COMMIT');
} catch (error) {
  db.exec('ROLLBACK');
  throw error;
}
const bySourceStatus = db.prepare("SELECT source_status,COUNT(*) AS count,SUM(actual_quantity) AS units FROM equipment WHERE source_sheet='T&M' GROUP BY source_status").all();
const byStatus = db.prepare("SELECT status,COUNT(*) AS count,SUM(actual_quantity) AS units FROM equipment WHERE source_sheet='T&M' GROUP BY status").all();
console.log(JSON.stringify({ sourceRows: rows.length, inserted, alreadyPresent: rows.length - inserted, bySourceStatus, byStatus }, null, 2));
