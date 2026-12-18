import crypto from 'node:crypto';
import { Pool, type PoolClient } from 'pg';
import type { PairingRequestRecord, LinkedDeviceRecord, LinkedSessionRecord } from './pairingEngine.ts';
import type { PairingStorage, PairingApprovalInput, StorageResult } from './pairingStorage.ts';

const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: process.env.PGSSL === 'true' ? { rejectUnauthorized: true } : undefined });
let schemaReady: Promise<void> | null = null;
async function ensureSchema() {
  if (!schemaReady) schemaReady = (async () => {
    if (!process.env.DATABASE_URL) throw new Error('DATABASE_URL is required for PostgreSQL pairing storage.');
    await pool.query(`CREATE TABLE IF NOT EXISTS paksap_records (
      kind text NOT NULL, owner_id text NOT NULL DEFAULT '', record_id text NOT NULL,
      payload jsonb NOT NULL, updated_at bigint NOT NULL,
      PRIMARY KEY(kind, owner_id, record_id)
    )`);
    await pool.query(`CREATE TABLE IF NOT EXISTS paksap_rate_limits (
      bucket_hash text PRIMARY KEY, hits bigint[] NOT NULL, updated_at bigint NOT NULL
    )`);
    await pool.query(`CREATE INDEX IF NOT EXISTS paksap_records_owner_kind ON paksap_records(kind, owner_id)`);
    await pool.query(`CREATE INDEX IF NOT EXISTS paksap_sessions_device ON paksap_records(owner_id, kind)`);
  })();
  return schemaReady;
}
async function tx<T>(fn: (c: PoolClient) => Promise<T>): Promise<T> {
  await ensureSchema(); const c = await pool.connect();
  try { await c.query('BEGIN'); const out = await fn(c); await c.query('COMMIT'); return out; }
  catch (e) { await c.query('ROLLBACK'); throw e; } finally { c.release(); }
}
const equal = (a: string,b: string) => { if (!a || !b) return false; const x=Buffer.from(a), y=Buffer.from(b); return x.length===y.length && crypto.timingSafeEqual(x,y); };
async function get<T>(c: PoolClient, kind:string, owner:string, id:string): Promise<T|null> {
 const r=await c.query('SELECT payload FROM paksap_records WHERE kind=$1 AND owner_id=$2 AND record_id=$3',[kind,owner,id]); return r.rowCount ? r.rows[0].payload as T : null;
}
async function put(c:PoolClient,kind:string,owner:string,id:string,payload:unknown,now=Date.now()) {
 await c.query(`INSERT INTO paksap_records(kind,owner_id,record_id,payload,updated_at) VALUES($1,$2,$3,$4,$5)
 ON CONFLICT(kind,owner_id,record_id) DO UPDATE SET payload=EXCLUDED.payload,updated_at=EXCLUDED.updated_at`,
 [kind,owner,id,JSON.stringify(payload),now]);
}
export class PostgresPairingStorage implements PairingStorage {
 async checkRateLimit(key:string,max:number,windowMs:number,now:number) {
  await ensureSchema(); const hash=crypto.createHash('sha256').update(key).digest('hex');
  return tx(async c=>{ await c.query('INSERT INTO paksap_rate_limits(bucket_hash,hits,updated_at) VALUES($1,$2,$3) ON CONFLICT(bucket_hash) DO NOTHING',[hash,[],now]); const r=await c.query('SELECT hits FROM paksap_rate_limits WHERE bucket_hash=$1 FOR UPDATE',[hash]);
   const hits=(r.rows[0]?.hits as number[]||[]).filter(t=>now-Number(t)<windowMs);
   if(hits.length>=max){await c.query('INSERT INTO paksap_rate_limits(bucket_hash,hits,updated_at) VALUES($1,$2,$3) ON CONFLICT(bucket_hash) DO UPDATE SET hits=$2,updated_at=$3',[hash,hits,now]);return false;}
   hits.push(now); await c.query('INSERT INTO paksap_rate_limits(bucket_hash,hits,updated_at) VALUES($1,$2,$3) ON CONFLICT(bucket_hash) DO UPDATE SET hits=$2,updated_at=$3',[hash,hits,now]); return true;
  });
 }
 async createPairing(r:PairingRequestRecord){await tx(async c=>{await put(c,'pairing','',r.pairingId,r,r.createdAt);});}
 async getPairing(id:string){return tx(c=>get<PairingRequestRecord>(c,'pairing','',id));}
 async markPairingScanned(id:string,challenge:string,uid:string,now:number):Promise<StorageResult<PairingRequestRecord>> {
  return tx(async c=>{const r=await get<PairingRequestRecord>(c,'pairing','',id);if(!r)return{status:'not_found'};if(now>=r.expiresAt)return{status:'expired'};if(r.consumed||['approved','rejected'].includes(r.status))return{status:'consumed'};if(!equal(r.challenge,challenge))return{status:'invalid_challenge'};if(r.status==='scanned'&&r.scannedByUid&&r.scannedByUid!==uid)return{status:'already_scanned'};const u={...r,status:'scanned' as const,scannedByUid:uid};await put(c,'pairing','',id,u,now);return{status:'success',data:u};});
 }
 async approvePairing(i:PairingApprovalInput):Promise<StorageResult<LinkedDeviceRecord>> {
  return tx(async c=>{const p=await get<PairingRequestRecord>(c,'pairing','',i.pairingId);if(!p)return{status:'not_found'};if(i.now>=p.expiresAt)return{status:'expired'};if(p.consumed||['approved','rejected'].includes(p.status))return{status:'consumed'};if(!equal(p.challenge,i.challenge))return{status:'invalid_challenge'};if(p.status!=='scanned'||p.scannedByUid!==i.uid)return{status:'wrong_user'};if(p.pcDeviceId!==i.device.deviceId||i.device.ownerId!==i.uid||i.session.uid!==i.uid||i.session.deviceId!==p.pcDeviceId)return{status:'conflict'};
   const old=await get<LinkedDeviceRecord>(c,'device',i.uid,i.device.deviceId);if(old?.status==='revoked')return{status:'revoked'};if(old?.isPrimary)return{status:'conflict'};
   const sessions=await c.query("SELECT record_id,payload FROM paksap_records WHERE kind='session' AND owner_id=$1 FOR UPDATE",[i.uid]);
   for(const row of sessions.rows){const s=row.payload as LinkedSessionRecord;if(s.deviceId===i.device.deviceId&&s.sessionId!==i.session.sessionId&&!s.revoked)await put(c,'session',i.uid,s.sessionId,{...s,revoked:true,lastActiveAt:i.now},i.now);}
   await put(c,'device',i.uid,i.device.deviceId,i.device,i.now);await put(c,'session',i.uid,i.session.sessionId,i.session,i.now);
   await put(c,'pairing','',i.pairingId,{...p,status:'approved',approvedByUid:i.uid,wrappedKeyBundle:i.wrappedKeyBundle,encryptedSnapshot:i.encryptedSnapshot,mobileEcdhPub:i.mobileEcdhPub,mobileSignPub:i.mobileSignPub,mobileProfile:i.mobileProfile||null,issuedPcToken:i.pcSessionToken,issuedSessionExpiresAt:i.session.expiresAt,consumed:false,processing:false},i.now);
   return{status:'success',data:i.device};});
 }
 async rejectPairing(id:string,challenge:string,uid:string,now:number):Promise<StorageResult<null>> {
  return tx(async c=>{const p=await get<PairingRequestRecord>(c,'pairing','',id);if(!p)return{status:'not_found'};if(now>=p.expiresAt)return{status:'expired'};if(p.consumed||['approved','rejected'].includes(p.status))return{status:'consumed'};if(!equal(p.challenge,challenge))return{status:'invalid_challenge'};if(p.status!=='scanned'||p.scannedByUid!==uid)return{status:'wrong_user'};await put(c,'pairing','',id,{...p,status:'rejected',consumed:true},now);return{status:'success',data:null};});
 }
 async claimPairing(id:string,bind:string,now:number):Promise<StorageResult<Record<string,unknown>>> {
  return tx(async c=>{
   const p=await get<PairingRequestRecord>(c,'pairing','',id);
   if(!p)return{status:'not_found'};
   if(!equal(p.browserBindToken,bind))return{status:'invalid_bind'};
   if(now>p.expiresAt&&p.status!=='approved')return{status:'expired'};
   if(p.status!=='approved')return{status:p.status==='rejected'?'consumed':'conflict'};
   if(p.sessionClaimed||p.consumed)return{status:'already_claimed'};
   if(!p.issuedSessionExpiresAt||now>=p.issuedSessionExpiresAt){
    await put(c,'pairing','',id,{...p,consumed:true,wrappedKeyBundle:undefined,encryptedSnapshot:undefined,mobileEcdhPub:undefined,mobileSignPub:undefined,mobileProfile:undefined,issuedPcToken:undefined},now);
    return{status:'expired'};
   }
   const payload={wrappedKeyBundle:p.wrappedKeyBundle||'',encryptedSnapshot:p.encryptedSnapshot||'',mobileEcdhPub:p.mobileEcdhPub||'',mobileSignPub:p.mobileSignPub||'',mobileProfile:p.mobileProfile||null,pcSessionToken:p.issuedPcToken||'',sessionExpiresAt:p.issuedSessionExpiresAt||0,uid:p.approvedByUid||'',deviceId:p.pcDeviceId};
   await put(c,'pairing','',id,{...p,sessionClaimed:true,consumed:true,wrappedKeyBundle:undefined,encryptedSnapshot:undefined,mobileEcdhPub:undefined,mobileSignPub:undefined,mobileProfile:undefined,issuedPcToken:undefined},now);
   return{status:'success',data:payload};
  });
 }
 async validateAndTouchSession(id:string,e:{uid:string;deviceId:string;expiresAt:number},now:number){return tx(async c=>{const s=await get<LinkedSessionRecord>(c,'session',e.uid,id);if(!s||s.revoked||s.expiresAt<=now||s.expiresAt!==e.expiresAt||s.deviceId!==e.deviceId)return null;const d=await get<LinkedDeviceRecord>(c,'device',e.uid,e.deviceId);if(!d||d.status!=='active')return null;const u={...s,lastActiveAt:now};await put(c,'session',e.uid,id,u,now);await put(c,'device',e.uid,e.deviceId,{...d,lastActiveAt:now},now);return u;});}
 async getSession(id:string){await ensureSchema();const r=await pool.query("SELECT payload FROM paksap_records WHERE kind='session' AND record_id=$1 LIMIT 1",[id]);return r.rowCount?r.rows[0].payload as LinkedSessionRecord:null;}
 async listUserDevices(uid:string,now:number){await ensureSchema();const r=await pool.query("SELECT payload FROM paksap_records WHERE kind='device' AND owner_id=$1",[uid]);return r.rows.map(x=>x.payload as LinkedDeviceRecord).filter(d=>d.status==='active');}
 async getDevice(uid:string,id:string){return tx(c=>get<LinkedDeviceRecord>(c,'device',uid,id));}
 async registerPrimaryDevice(d:LinkedDeviceRecord){await tx(async c=>{const old=await get<LinkedDeviceRecord>(c,'device',d.ownerId,d.deviceId);if(old&&(old.status==='revoked'||!old.isPrimary))throw new Error('PAKSAP_DEVICE_ID_CONFLICT');await put(c,'device',d.ownerId,d.deviceId,d,d.linkedAt);});}
 async revokeDevice(uid:string,id:string,now:number){return tx(async c=>{const d=await get<LinkedDeviceRecord>(c,'device',uid,id);if(!d||d.isPrimary||d.status==='revoked')return false;await put(c,'device',uid,id,{...d,status:'revoked',lastActiveAt:now},now);const r=await c.query("SELECT record_id,payload FROM paksap_records WHERE kind='session' AND owner_id=$1 FOR UPDATE",[uid]);for(const row of r.rows){const s=row.payload as LinkedSessionRecord;if(s.deviceId===id&&!s.revoked)await put(c,'session',uid,s.sessionId,{...s,revoked:true,lastActiveAt:now},now);}return true;});}
 async revokeSession(uid:string,id:string,now:number){return tx(async c=>{const s=await get<LinkedSessionRecord>(c,'session',uid,id);if(!s||s.revoked)return false;await put(c,'session',uid,id,{...s,revoked:true,lastActiveAt:now},now);return true;});}
 async isDeviceRevoked(uid:string,id:string){const d=await this.getDevice(uid,id);return d?.status==='revoked';}
 async isActiveDevice(uid:string,id:string){const d=await this.getDevice(uid,id);return d?.status==='active';}
}
