const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { db, audit } = require('./db');

const root = __dirname;
const port = Number(process.env.PORT || 3014);
const types = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.json': 'application/json; charset=utf-8', '.svg': 'image/svg+xml' };
const sessions = new Map();
const loginAttempts = new Map();
const signupAttempts = new Map();
const emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const accessoryDefaults = {
  'MECF-001':['Power cable','Protective case'], 'MECF-002':['Probe set','Power cable'],
  'MECF-003':['ECG leads','Power cable'], 'MECF-004':['Paddles','Battery pack'],
  'MECF-005':['Camera body','Lens','Battery','Charger'], 'MECF-006':['Breathing circuit','Power cable'],
  'MECF-007':['Battery','Charger','Protective case'], 'MECF-008':['ECG leads','Paper roll'],
  'MECF-009':['Humidifier bottle','Nasal cannula'], 'MECF-010':['Sensor','Battery'], 'MECF-011':['Tubing','Collection jar'],
};
const send = (res, status, value) => { res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }); res.end(JSON.stringify(value)); };
function body(req) {
  return new Promise((resolve, reject) => {
    let raw = ''; req.on('data', part => { raw += part; if (raw.length > 1_000_000) req.destroy(); });
    req.on('end', () => { try { resolve(raw ? JSON.parse(raw) : {}); } catch { reject(new Error('Request body must be valid JSON')); } });
    req.on('error', reject);
  });
}
function required(data, keys) { return keys.filter(key => typeof data[key] !== 'string' || !data[key].trim()); }
function nextId(table, prefix) {
  const row = db.prepare(`SELECT id FROM ${table} WHERE id LIKE ? ORDER BY id DESC LIMIT 1`).get(`${prefix}-%`);
  return `${prefix}-${String((Number(row?.id.split('-').at(-1)) || 0) + 1).padStart(3, '0')}`;
}
function requestRow(id) { return db.prepare('SELECT * FROM requests WHERE id=?').get(id); }
function getUser(req) {
  const token = req.headers.authorization?.replace(/^Bearer\s+/i, '');
  const session = token && sessions.get(token);
  if (!session || session.expires < Date.now()) { if (token) sessions.delete(token); return null; }
  return session.user;
}
function sameUser(user, requester) { return user.role === 'Admin' || user.name === requester; }
function updateRequestStatus(id, status) {
  const req = requestRow(id); if (!req) return null;
  db.prepare('UPDATE requests SET status=?,updated_at=CURRENT_TIMESTAMP WHERE id=?').run(status, id);
  db.prepare('UPDATE equipment SET status=?,updated_at=CURRENT_TIMESTAMP WHERE id=?').run(status, req.equipment_id);
  audit('request', id, 'status_changed', { status: req.status }, { status }); return req;
}

async function api(req, res, url) {
  const method = req.method, parts = url.pathname.split('/').filter(Boolean).map(decodeURIComponent);
  const resource = parts[1], id = parts[2];
  try {
    if (method === 'GET' && url.pathname === '/api/health') return send(res, 200, { status: 'ok', timezone: 'Asia/Kolkata' });
    if (method === 'GET' && url.pathname === '/api/company-lookup') {
      // Best-effort autofill only: looks up a phone number already on file for an existing
      // account with a matching company name. There is no external company-directory
      // integration here — this only ever reflects data this app itself has collected.
      const name = (url.searchParams.get('name') || '').trim();
      if (name.length < 2) return send(res, 200, { phone: null });
      const match = db.prepare("SELECT phone FROM users WHERE lower(department)=lower(?) AND phone IS NOT NULL AND phone<>'' ORDER BY created_at DESC LIMIT 1").get(name);
      return send(res, 200, { phone: match?.phone || null });
    }
    if (method === 'POST' && url.pathname === '/api/login') {
      const v=await body(req), missing=required(v,['email','password']);if(missing.length)return send(res,400,{error:'Enter email and password'});
      const loginKey=`${req.socket.remoteAddress}:${v.email.trim().toLowerCase()}`,attempt=loginAttempts.get(loginKey);
      if(attempt&&attempt.count>=5&&Date.now()<attempt.until)return send(res,429,{error:'Too many attempts. Try again in a few minutes.'});
      const user=db.prepare('SELECT * FROM users WHERE lower(email)=lower(?) AND active=1').get(v.email.trim());
      const hash=user&&user.salt&&crypto.scryptSync(v.password,user.salt,64).toString('hex');
      if(!user||!user.salt||!crypto.timingSafeEqual(Buffer.from(hash,'hex'),Buffer.from(user.password_hash,'hex'))){
        const next={count:(attempt?.count||0)+1,until:Date.now()+15*60*1000};loginAttempts.set(loginKey,next);
        return send(res,401,{error:'Email or password is incorrect'});
      }
      loginAttempts.delete(loginKey);
      const token=crypto.randomBytes(32).toString('hex');sessions.set(token,{user:{id:user.id,name:user.name,email:user.email,department:user.department,phone:user.phone,role:user.role},expires:Date.now()+12*60*60*1000});
      audit('user',user.id,'login',null,{role:user.role});return send(res,200,{token,user:{id:user.id,name:user.name,email:user.email,department:user.department,phone:user.phone,role:user.role}});
    }
    if (method === 'POST' && url.pathname === '/api/signup') {
      const v=await body(req), missing=required(v,['name','email','company','phone','password']);
      if(missing.length)return send(res,400,{error:`Required fields: ${missing.join(', ')}`});
      if(!emailPattern.test(v.email.trim()))return send(res,400,{error:'Enter a valid email address'});
      if(v.password.length<8)return send(res,400,{error:'Password must be at least 8 characters'});
      const signupKey=req.socket.remoteAddress,attempt=signupAttempts.get(signupKey);
      if(attempt&&attempt.count>=10&&Date.now()<attempt.until)return send(res,429,{error:'Too many accounts created from this network. Try again later.'});
      const id=nextId('users','USR'),salt=crypto.randomBytes(16).toString('hex'),hash=crypto.scryptSync(v.password,salt,64).toString('hex');
      // Role is always Requester here — self-signup must never be able to grant Admin access.
      db.prepare('INSERT INTO users(id,name,email,department,phone,role,password_hash,salt) VALUES(?,?,?,?,?,?,?,?)').run(id,v.name.trim(),v.email.trim(),v.company.trim(),v.phone.trim(),'Requester',hash,salt);
      signupAttempts.set(signupKey,{count:(attempt?.count||0)+1,until:Date.now()+60*60*1000});
      const user={id,name:v.name.trim(),email:v.email.trim(),department:v.company.trim(),phone:v.phone.trim(),role:'Requester'};
      const token=crypto.randomBytes(32).toString('hex');sessions.set(token,{user,expires:Date.now()+12*60*60*1000});
      audit('user',id,'signup',null,{role:'Requester'});return send(res,201,{token,user});
    }
    if (method === 'POST' && url.pathname === '/api/logout') {const user=getUser(req);const token=req.headers.authorization?.replace(/^Bearer\s+/i,'');if(token)sessions.delete(token);if(user)audit('user',user.id,'logout',null,null);return send(res,200,{ok:true});}
    if (method === 'GET' && url.pathname === '/api/me') {const user=getUser(req);return user?send(res,200,{user}):send(res,401,{error:'Sign in required'});}
    if (method === 'GET' && url.pathname === '/api/users') {const user=getUser(req);if(!user)return send(res,401,{error:'Sign in required'});if(user.role!=='Admin')return send(res,403,{error:'Admin access required'});return send(res,200,db.prepare('SELECT id,name,email,department,phone,role,active,created_at FROM users ORDER BY id').all());}
    if (method === 'GET' && url.pathname === '/api/bootstrap') {const user=getUser(req);if(!user)return send(res,401,{error:'Sign in required'});return send(res,200,{
      user,
      equipment: db.prepare("SELECT * FROM equipment WHERE source_sheet='T&M' ORDER BY id").all().map(e=>({...e,available_quantity:['Available','Requested'].includes(e.status)?Math.max(0,e.actual_quantity-db.prepare("SELECT COALESCE(SUM(quantity-quantity_returned),0) AS n FROM requests WHERE equipment_id=? AND status NOT IN ('Rejected','Returned','Cancelled')").get(e.id).n):0,accessories:db.prepare('SELECT name FROM equipment_accessories WHERE equipment_id=?').all(e.id).map(a=>a.name).length?db.prepare('SELECT name FROM equipment_accessories WHERE equipment_id=?').all(e.id).map(a=>a.name):(accessoryDefaults[e.id]||[])})),
      requests: (user.role==='Admin'?db.prepare("SELECT r.* FROM requests r JOIN equipment e ON e.id=r.equipment_id WHERE e.source_sheet='T&M' ORDER BY r.created_at DESC,r.id DESC").all():db.prepare("SELECT r.* FROM requests r JOIN equipment e ON e.id=r.equipment_id WHERE e.source_sheet='T&M' AND r.requester=? ORDER BY r.created_at DESC,r.id DESC").all(user.name)).map(r=>({...r,dispatch:r.dispatch_json?JSON.parse(r.dispatch_json):null,return:r.return_json?JSON.parse(r.return_json):null,approval:r.approval_json?JSON.parse(r.approval_json):null,history:db.prepare('SELECT action,old_value,new_value,actor,occurred_at FROM audit_log WHERE entity_id=? ORDER BY id').all(r.id)})),
      extensions: user.role==='Admin'?db.prepare("SELECT x.* FROM extensions x JOIN requests r ON r.id=x.request_id JOIN equipment e ON e.id=r.equipment_id WHERE e.source_sheet='T&M' ORDER BY x.created_at DESC,x.id DESC").all():db.prepare("SELECT x.* FROM extensions x JOIN requests r ON r.id=x.request_id JOIN equipment e ON e.id=r.equipment_id WHERE e.source_sheet='T&M' AND x.holder=? ORDER BY x.created_at DESC,x.id DESC").all(user.name),
      audit: user.role==='Admin'?db.prepare("SELECT * FROM audit_log WHERE entity_id IN (SELECT id FROM equipment WHERE source_sheet='T&M') OR entity_id IN (SELECT r.id FROM requests r JOIN equipment e ON e.id=r.equipment_id WHERE e.source_sheet='T&M') OR entity_id IN (SELECT id FROM users) ORDER BY id DESC LIMIT 100").all():[],
    });}
    if (method === 'GET' && url.pathname === '/api/equipment') {
      const user=getUser(req);if(!user)return send(res,401,{error:'Sign in required'});
      const q = `%${url.searchParams.get('q') || ''}%`, status = url.searchParams.get('status'), category = url.searchParams.get('category');
      return send(res, 200, db.prepare(`SELECT * FROM equipment WHERE source_sheet='T&M' AND (name LIKE ? OR id LIKE ? OR serial LIKE ? OR make LIKE ? OR model LIKE ?) AND (? IS NULL OR status=?) AND (? IS NULL OR category=?) ORDER BY id`).all(q,q,q,q,q,status,status,category,category));
    }
    if (method === 'POST' && url.pathname === '/api/equipment') {
      const user=getUser(req);if(!user)return send(res,401,{error:'Sign in required'});if(user.role!=='Admin')return send(res,403,{error:'Admin access required'});
      const v = await body(req), missing = required(v, ['name','category','serial','location']);
      if (missing.length) return send(res, 400, { error: `Required fields: ${missing.join(', ')}` });
      const id = nextId('equipment','MECF'), values = { ...v, id };
      db.prepare('INSERT INTO equipment(id,name,category,serial,make,model,location,condition,status,custodian,source_sheet,source_status) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)').run(id,v.name,v.category,v.serial,v.make||'',v.model||'',v.location,v.condition||'Good','Available','—','T&M','Manual Entry');
      for(const accessory of (v.accessories||[]).filter(Boolean))db.prepare('INSERT OR IGNORE INTO equipment_accessories(equipment_id,name) VALUES(?,?)').run(id,accessory);
      audit('equipment',id,'created',null,values); return send(res,201,db.prepare('SELECT * FROM equipment WHERE id=?').get(id));
    }
    if (method === 'GET' && url.pathname === '/api/requests') {const user=getUser(req);if(!user)return send(res,401,{error:'Sign in required'});return send(res,200,user.role==='Admin'?db.prepare("SELECT r.* FROM requests r JOIN equipment e ON e.id=r.equipment_id WHERE e.source_sheet='T&M' ORDER BY r.created_at DESC,r.id DESC").all():db.prepare("SELECT r.* FROM requests r JOIN equipment e ON e.id=r.equipment_id WHERE e.source_sheet='T&M' AND r.requester=? ORDER BY r.created_at DESC,r.id DESC").all(user.name));}
    if (method === 'POST' && url.pathname === '/api/requests') {
      const user=getUser(req);if(!user)return send(res,401,{error:'Sign in required'});
      const v=await body(req), missing=required(v,['equipmentId','requester','department','destination','purpose','from','due']);
      if(missing.length)return send(res,400,{error:`Required fields: ${missing.join(', ')}`});
      if(v.due<v.from)return send(res,400,{error:'Return date must be on or after the required-from date'});
      const item=db.prepare('SELECT * FROM equipment WHERE id=?').get(v.equipmentId);
      if(!item)return send(res,404,{error:'Equipment not found'});
      const quantity=Number(v.quantity||1);if(!Number.isInteger(quantity)||quantity<1)return send(res,400,{error:'Quantity must be a positive whole number'});
      if(!['Available','Requested'].includes(item.status))return send(res,409,{error:`Equipment is ${item.status} and cannot be requested`});
      const remaining=item.actual_quantity-db.prepare("SELECT COALESCE(SUM(quantity-quantity_returned),0) AS n FROM requests WHERE equipment_id=? AND status NOT IN ('Rejected','Returned','Cancelled')").get(item.id).n;
      if(quantity>remaining)return send(res,409,{error:`Only ${Math.max(0,remaining)} unit(s) are currently available`});
      const requester=user.role==='Requester'?user.name:v.requester,department=user.role==='Requester'?user.department:v.department;
      const year=new Date().toLocaleDateString('en-CA',{timeZone:'Asia/Kolkata'}).slice(0,4),last=db.prepare('SELECT id FROM requests WHERE id LIKE ? ORDER BY id DESC LIMIT 1').get(`MECF-REQ-${year}-%`),seq=String((Number(last?.id.split('-').at(-1))||0)+1).padStart(4,'0'),requestCode=`MECF-REQ-${year}-${seq}`, values={id:requestCode,equipmentId:item.id,item:item.name,requester,department,destination:v.destination,purpose:v.purpose,from:v.from,due:v.due,quantity,status:'Requested',priority:v.priority||'Normal'};
      db.prepare('INSERT INTO requests(id,equipment_id,item,requester,department,destination,purpose,from_date,due_date,status,priority,quantity) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)').run(requestCode,item.id,item.name,requester,department,v.destination,v.purpose,v.from,v.due,'Requested',v.priority||'Normal',quantity);
      db.prepare("UPDATE equipment SET status='Requested',updated_at=CURRENT_TIMESTAMP WHERE id=?").run(item.id);audit('request',requestCode,'created',null,values);return send(res,201,requestRow(requestCode));
    }
    if (method === 'POST' && resource === 'requests' && parts[3] === 'decision') {
      const user=getUser(req);if(!user)return send(res,401,{error:'Sign in required'});if(user.role!=='Admin')return send(res,403,{error:'Admin access required'});
      const v=await body(req), missing=required(v,['decision']); if(missing.length)return send(res,400,{error:`Required field: ${missing[0]}`});
      const r=requestRow(id);if(!r)return send(res,404,{error:'Request not found'});
      if(r.status!=='Requested')return send(res,409,{error:`Cannot decide a request in ${r.status} status`});
      if(['Reject','Return for changes'].includes(v.decision)&&!v.comment?.trim())return send(res,400,{error:'A reason or change request comment is required'});
      if(v.decision==='Approve'){
        if(!v.returnDate||v.returnDate< v.fromDate)return send(res,400,{error:'Approval requires a valid mandatory return date'});
        const quantity=Number(v.quantity||r.quantity);if(!Number.isInteger(quantity)||quantity<1||quantity>r.quantity)return send(res,400,{error:`Approved quantity must be from 1 to ${r.quantity}`});
        const conditions={returnDate:v.returnDate,quantity,alternateEquipment:v.alternateEquipment||'',condition:v.condition||'',comment:v.comment||''};
        db.prepare("UPDATE requests SET status='Approved',due_date=?,quantity=?,approval_json=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").run(v.returnDate,quantity,JSON.stringify(conditions),id);
        db.prepare("UPDATE equipment SET status='Approved',updated_at=CURRENT_TIMESTAMP WHERE id=?").run(r.equipment_id);audit('request',id,'approved',{status:r.status},{status:'Approved',...conditions});return send(res,200,requestRow(id));
      }
      const target={Approve:'Approved',Reject:'Rejected','Return for changes':'Changes Requested'}[v.decision];if(!target)return send(res,400,{error:'Decision must be Approve, Reject or Return for changes'});
      const old=r.status;db.prepare('UPDATE requests SET status=?,updated_at=CURRENT_TIMESTAMP WHERE id=?').run(target,id);db.prepare('UPDATE equipment SET status=?,updated_at=CURRENT_TIMESTAMP WHERE id=?').run(target==='Approved'?'Approved':'Available',r.equipment_id);audit('request',id,target.toLowerCase().replaceAll(' ','_'),{status:old},{status:target,comment:v.comment||''});return send(res,200,requestRow(id));
    }
    if (method === 'POST' && resource === 'requests' && parts[3] === 'ready') {
      const user=getUser(req);if(!user)return send(res,401,{error:'Sign in required'});if(user.role!=='Admin')return send(res,403,{error:'Admin access required'});
      const r=requestRow(id);if(!r)return send(res,404,{error:'Request not found'});if(r.status!=='Approved')return send(res,409,{error:`Request must be Approved, currently ${r.status}`});updateRequestStatus(id,'Ready for Pickup');return send(res,200,requestRow(id));
    }
    if (method === 'POST' && resource === 'requests' && parts[3] === 'dispatch') {
      const user=getUser(req);if(!user)return send(res,401,{error:'Sign in required'});if(user.role!=='Admin')return send(res,403,{error:'Admin access required'});
      const v=await body(req), missing=required(v,['receiver','contact','destination','proofType','proofReference']);if(missing.length)return send(res,400,{error:`Required dispatch handover proof fields: ${missing.join(', ')}`});
      if(!['Acknowledgement','OTP','Digital signature','Photo','Dispatch document'].includes(v.proofType))return send(res,400,{error:'Choose a valid handover proof type'});
      const r=requestRow(id);if(!r)return send(res,404,{error:'Request not found'});if(r.status!=='Ready for Pickup')return send(res,409,{error:'Request must be Ready for Pickup before dispatch'});
      const requiredAccessories=db.prepare('SELECT name FROM equipment_accessories WHERE equipment_id=?').all(r.equipment_id).map(x=>x.name),requiredList=requiredAccessories.length?requiredAccessories:(accessoryDefaults[r.equipment_id]||[]),confirmed=v.confirmedAccessories||[];
      if(requiredList.some(a=>!confirmed.includes(a)))return send(res,400,{error:`Confirm all required accessories: ${requiredList.filter(a=>!confirmed.includes(a)).join(', ')}`});
      db.prepare("UPDATE requests SET status='Dispatched',dispatch_json=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").run(JSON.stringify({...v,requiredAccessories}),id);db.prepare("UPDATE equipment SET status='Dispatched',custodian=?,location=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").run(v.receiver,v.destination,r.equipment_id);audit('dispatch',id,'dispatched',{status:r.status},{...v,requiredAccessories,status:'Dispatched'});return send(res,200,requestRow(id));
    }
    if (method === 'POST' && resource === 'requests' && parts[3] === 'return-initiation') {
      const user=getUser(req);if(!user)return send(res,401,{error:'Sign in required'});
      const r=requestRow(id);if(!r)return send(res,404,{error:'Request not found'});if(user.role==='Requester'&&!sameUser(user,r.requester))return send(res,403,{error:'You can only initiate a return for your own request'});if(!['Dispatched','Overdue','Extension Requested'].includes(r.status))return send(res,409,{error:'Only equipment in custody can be returned'});
      db.prepare("UPDATE requests SET status='Return Pending Confirmation',return_initiated_at=CURRENT_TIMESTAMP,updated_at=CURRENT_TIMESTAMP WHERE id=?").run(id);audit('return',id,'return_initiated',{status:r.status},{status:'Return Pending Confirmation'});return send(res,200,requestRow(id));
    }
    if (method === 'POST' && resource === 'requests' && parts[3] === 'return') {
      const user=getUser(req);if(!user)return send(res,401,{error:'Sign in required'});if(user.role!=='Admin')return send(res,403,{error:'Admin access required'});
      const v=await body(req), missing=required(v,['returnedBy','receivedBy','condition','nextStatus']);if(missing.length)return send(res,400,{error:`Required fields: ${missing.join(', ')}`});
      const r=requestRow(id);if(!r)return send(res,404,{error:'Request not found'});if(r.status!=='Return Pending Confirmation')return send(res,409,{error:'Requester must initiate return before Admin confirmation'});
      if(!['Available','Under Maintenance','Damaged'].includes(v.nextStatus))return send(res,400,{error:'Invalid equipment status after return'});
      if(!v.proofType||!v.proofReference)return send(res,400,{error:'Return confirmation requires condition proof (photo, signature or inspection reference)'});
      db.prepare("UPDATE requests SET status='Returned',return_json=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").run(JSON.stringify(v),id);db.prepare('UPDATE equipment SET status=?,condition=?,custodian=?,location=?,updated_at=CURRENT_TIMESTAMP WHERE id=?').run(v.nextStatus,v.condition,'—','New Delhi HQ',r.equipment_id);audit('return',id,'return_confirmed',{status:r.status},{...v,status:'Returned'});return send(res,200,requestRow(id));
    }
    if (method === 'GET' && url.pathname === '/api/extensions') {const user=getUser(req);if(!user)return send(res,401,{error:'Sign in required'});return send(res,200,user.role==='Admin'?db.prepare("SELECT x.* FROM extensions x JOIN requests r ON r.id=x.request_id JOIN equipment e ON e.id=r.equipment_id WHERE e.source_sheet='T&M' ORDER BY x.created_at DESC,x.id DESC").all():db.prepare("SELECT x.* FROM extensions x JOIN requests r ON r.id=x.request_id JOIN equipment e ON e.id=r.equipment_id WHERE e.source_sheet='T&M' AND x.holder=? ORDER BY x.created_at DESC,x.id DESC").all(user.name));}
    if (method === 'POST' && url.pathname === '/api/extensions') {
      const user=getUser(req);if(!user)return send(res,401,{error:'Sign in required'});
      const v=await body(req),missing=required(v,['requestId','holder','reason','proposedDate']);if(missing.length)return send(res,400,{error:`Required fields: ${missing.join(', ')}`});const r=requestRow(v.requestId);if(!r)return send(res,404,{error:'Request not found'});if(!['Dispatched','Overdue'].includes(r.status))return send(res,409,{error:'An extension can only be requested for dispatched equipment'});if(v.proposedDate<=r.due_date)return send(res,400,{error:'Proposed date must be later than the current due date'});
      if(user.role==='Requester'&&!sameUser(user,r.requester))return send(res,403,{error:'You can only request an extension for your own equipment'});
      const eid=nextId('extensions','EXT'),holder=user.role==='Requester'?user.name:v.holder;db.prepare("INSERT INTO extensions(id,request_id,holder,reason,proposed_date,status) VALUES(?,?,?,?,?,'Pending')").run(eid,v.requestId,holder,v.reason,v.proposedDate);db.prepare("UPDATE requests SET status='Extension Requested',updated_at=CURRENT_TIMESTAMP WHERE id=?").run(r.id);db.prepare("UPDATE equipment SET status='Extension Requested',updated_at=CURRENT_TIMESTAMP WHERE id=?").run(r.equipment_id);audit('extension',eid,'requested',null,{...v,holder});return send(res,201,db.prepare('SELECT * FROM extensions WHERE id=?').get(eid));
    }
    if (method === 'POST' && resource === 'extensions' && parts[3] === 'decision') {
      const user=getUser(req);if(!user)return send(res,401,{error:'Sign in required'});if(user.role!=='Admin')return send(res,403,{error:'Admin access required'});
      const v=await body(req);if(!['Approve','Reject'].includes(v.decision))return send(res,400,{error:'Decision must be Approve or Reject'});const ext=db.prepare('SELECT * FROM extensions WHERE id=?').get(id);if(!ext)return send(res,404,{error:'Extension not found'});if(ext.status!=='Pending')return send(res,409,{error:`Extension is already ${ext.status}`});const r=requestRow(ext.request_id);db.prepare('UPDATE extensions SET status=? WHERE id=?').run(v.decision+'d',id);
      if(v.decision==='Approve'){db.prepare("UPDATE requests SET original_due_date=COALESCE(original_due_date,due_date),due_date=?,status='Dispatched',updated_at=CURRENT_TIMESTAMP WHERE id=?").run(ext.proposed_date,r.id);db.prepare("UPDATE equipment SET status='Dispatched' WHERE id=?").run(r.equipment_id)}else{db.prepare("UPDATE requests SET status='Overdue',updated_at=CURRENT_TIMESTAMP WHERE id=?").run(r.id);db.prepare("UPDATE equipment SET status='Overdue' WHERE id=?").run(r.equipment_id)}audit('extension',id,`extension_${v.decision.toLowerCase()}`,{status:ext.status,due_date:r.due_date},{status:v.decision+'d',due_date:v.decision==='Approve'?ext.proposed_date:r.due_date,reason:v.comment||''});return send(res,200,db.prepare('SELECT * FROM extensions WHERE id=?').get(id));
    }
    if (method === 'GET' && url.pathname === '/api/audit') {const user=getUser(req);if(!user)return send(res,401,{error:'Sign in required'});if(user.role!=='Admin')return send(res,403,{error:'Admin access required'});return send(res,200,db.prepare('SELECT * FROM audit_log ORDER BY id DESC LIMIT 500').all());}
    return send(res,404,{error:'API route not found'});
  } catch(error) {
    if (error.code === 'SQLITE_CONSTRAINT_UNIQUE') return send(res,409,{error:'A record with that identifier already exists'});
    console.error(error);return send(res,400,{error:error.message||'Request failed'});
  }
}

http.createServer(async (req,res)=>{
  const url=new URL(req.url,`http://${req.headers.host}`);
  if(url.pathname.startsWith('/api/'))return api(req,res,url);
  const requested=url.pathname==='/'?'index.html':url.pathname.replace(/^\/+/,''),file=path.resolve(root,requested);
  if(!file.startsWith(root+path.sep)&&file!==path.join(root,'index.html')){res.writeHead(403).end('Forbidden');return}
  fs.readFile(file,(error,content)=>{if(error){res.writeHead(error.code==='ENOENT'?404:500).end('Not found');return}res.writeHead(200,{'Content-Type':types[path.extname(file)]||'application/octet-stream','X-Content-Type-Options':'nosniff'});res.end(content)});
}).listen(port,'127.0.0.1',()=>console.log(`MECF server running at http://localhost:${port}`));

function markOverdue() {
  const now = new Date().toLocaleDateString('en-CA', { timeZone: 'Asia/Kolkata' });
  const due = db.prepare("SELECT id,equipment_id,status,due_date,requester,escalation_level FROM requests WHERE status IN ('Dispatched','Return Pending Confirmation') AND due_date < ?").all(now);
  for (const row of due) {
    const days=Math.floor((Date.parse(`${now}T00:00:00Z`)-Date.parse(`${row.due_date}T00:00:00Z`))/86400000);
    const level=days>=30?5:days>=15?4:days>=7?3:days>=3?2:days>=1?1:0;
    const label=level>=5?'Potentially Lost — Investigation Required':level>=4?'Critical':level>=3?'High Priority':level>=2?'Admin Notified':level>=1?'Holder Reminder':'Overdue';
    if(row.status==='Dispatched')db.prepare("UPDATE requests SET status='Overdue',updated_at=CURRENT_TIMESTAMP WHERE id=?").run(row.id);
    db.prepare("UPDATE equipment SET status='Overdue',updated_at=CURRENT_TIMESTAMP WHERE id=?").run(row.equipment_id);
    if(level>row.escalation_level){
      db.prepare('UPDATE requests SET escalation_level=? WHERE id=?').run(level,row.id);
      audit('request',row.id,level>=5?'potentially_lost_investigation':level>=4?'critical_escalation':level>=3?'high_priority_escalation':level>=2?'admin_escalation':'holder_reminder',{escalation_level:row.escalation_level},{escalation_level:level,label,days_overdue:days,requester:row.requester,notification:'in_app_email_queue_placeholder'});
    }else if(level>=4){audit('request',row.id,'daily_admin_escalation',{escalation_level:level},{label,days_overdue:days,notification:'in_app_email_queue_placeholder'});}
  }
}
markOverdue();
setInterval(markOverdue,60*60*1000).unref();
