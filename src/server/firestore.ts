import { applicationDefault, cert, getApps, initializeApp } from 'firebase-admin/app';
import { getFirestore } from 'firebase-admin/firestore';

const PROJECT_ID = process.env.FIREBASE_PROJECT_ID || 'virtual-airlock-0zp2g';
const DATABASE_ID = 'ai-studio-62b30bc2-788e-4cde-83b1-6385cf14ebe8';

function getAdminCredential() {
  const raw =
    process.env.FIREBASE_SERVICE_ACCOUNT_JSON ||
    (process.env.FIREBASE_SERVICE_ACCOUNT_JSON_BASE64
      ? Buffer.from(process.env.FIREBASE_SERVICE_ACCOUNT_JSON_BASE64, 'base64').toString('utf8')
      : '');

  if (!raw) return applicationDefault();

  let account: { project_id?: string; client_email?: string; private_key?: string };
  try {
    account = JSON.parse(raw);
  } catch {
    throw new Error('Firebase service-account environment variable is not valid JSON.');
  }

  if (!account.client_email || !account.private_key) {
    throw new Error('Firebase service-account JSON must include client_email and private_key.');
  }

  return cert({
    projectId: account.project_id || PROJECT_ID,
    clientEmail: account.client_email,
    privateKey: account.private_key.replace(/\\n/g, '\n'),
  });
}

const existingApp = getApps().find((candidate) => candidate.name === 'paksap-admin');
const app = existingApp || initializeApp(
  {
    credential: getAdminCredential(),
    projectId: PROJECT_ID,
  },
  'paksap-admin'
);

export const pairingDb = getFirestore(app, DATABASE_ID);
export { PROJECT_ID, DATABASE_ID };
