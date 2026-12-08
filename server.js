require('dotenv').config();
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const jwt = require('jsonwebtoken');

const admin = require('firebase-admin');
if (!admin.apps.length && process.env.FIREBASE_PROJECT_ID) {
  admin.initializeApp({
    credential: admin.credential.cert({
      projectId: process.env.FIREBASE_PROJECT_ID,
      clientEmail: process.env.FIREBASE_CLIENT_EMAIL,
      privateKey: (process.env.FIREBASE_PRIVATE_KEY || '').replace(/\\n/g, '\n')
    })
  });
}
const app = express();
const DB_FILE = path.join(__dirname, 'database.json');

app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors());
app.use(express.json({ limit: '25mb' }));
app.use(express.static(require('fs').existsSync(path.join(__dirname, 'dist', 'index.html')) ? path.join(__dirname, 'dist') : path.join(__dirname, 'public')));

const JWT_SECRET = process.env.JWT_SECRET || 'banjara_prod_secret_key_2026';
const ADMIN_PHONES = (process.env.ADMIN_PHONES || '9632712034,6364777959').split(',').map(p => p.trim());
const otpStore = new Map();

function readDb() {
  if (!fs.existsSync(DB_FILE)) {
    const initial = {
      nextBillNumber: 3800,
      students: [],
      trainers: [
        { id: 'tr-roshan', loginId: 'TR-101', name: 'Roshan Chavan', car: 'Kia Seltos (Petrol - Manual)', branch: 'Banjara Driving School — New Thippasandra Main Road', phone: '9731444604', photo: '/uploads/trainers/roshan-chavan.jpg' },
        { id: 'tr-ajay', loginId: 'TR-102', name: 'Ajay Rathod', car: 'Hyundai i20 (Petrol - Manual)', branch: 'Banjara Driving School — New Thippasandra Main Road', phone: '9731444604', photo: '' },
        { id: 'tr-tirupati', loginId: 'TR-103', name: 'Tirupati Jadhav', car: 'Tata Nexon (Petrol - Manual)', branch: 'Hi Banjara Driving School — Cambridge Layout Halasuru', phone: '9731444704', photo: '' },
        { id: 'tr-rohit', loginId: 'TR-104', name: 'Rohit Rathod', car: 'Honda Amaze (Diesel - Manual)', branch: 'Hi Banjara Driving School — Cambridge Layout Halasuru', phone: '9731444704', photo: '' }
      ],
      petrolRequests: [],
      slotChangeRequests: [],
      attendanceEditRequests: [],
      reviews: [],
      galleryItems: [],
      plans: [],
      slotMatrix: {},
      websiteSettings: {},
      festivalOffer: { active: false },
      paymentSettings: { merchantName: 'Banjara Driving School', upiId: 'banjaradriving@okaxis', methodsLabel: 'PhonePe • Google Pay (GPay) • Paytm • Cash at Office Branch', qrImage: '' }
    };
    fs.writeFileSync(DB_FILE, JSON.stringify(initial, null, 2), 'utf8');
    return initial;
  }
  return JSON.parse(fs.readFileSync(DB_FILE, 'utf8').replace(/^\uFEFF/, ''));
}

function writeDb(data) {
  fs.writeFileSync(DB_FILE, JSON.stringify(data, null, 2), 'utf8');
}

const otpLimiter = rateLimit({
  windowMs: 2 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many OTP requests. Please wait 2 minutes.' }
});

app.post('/api/otp/send', async (req, res) => {
  const cleanPhone = String(req.body.phone || '').replace(/\D/g, '').slice(-10);
  const role = req.body.role || 'visitor';
  if (cleanPhone.length !== 10) return res.status(400).json({ error: 'Enter a valid 10-digit mobile number.' });

  if (role === 'admin') {
    const allowedAdmins = (process.env.ADMIN_PHONES || '').split(',').map(p => p.trim()).filter(Boolean);
    if (!allowedAdmins.includes(cleanPhone)) {
      return res.status(403).json({ error: 'Access Denied.' });
    }
    return res.json({ success: true, message: 'Authorized number verified. Enter your 6-digit Secret Admin PIN.' });
  }

  const currentState = (typeof readState === 'function') ? await readState() : {};

  if (role === 'trainer') {
    const trainers = Array.isArray(currentState.trainers) ? currentState.trainers : [];
    const matchedTrainer = trainers.find(t => String(t.phone || '').replace(/\D/g, '').slice(-10) === cleanPhone);
    if (!matchedTrainer) {
      return res.status(403).json({ error: 'Access Denied: Mobile number is not registered as a Trainer.' });
    }
  }

  if (role === 'student') {
    const students = Array.isArray(currentState.students) ? currentState.students : [];
    const matchedStudent = students.find(s => String(s.phone || '').replace(/\D/g, '').slice(-10) === cleanPhone);
    if (!matchedStudent) {
      return res.status(403).json({ error: 'Access Denied: Not Registered.' });
    }
  }

  const code = String(Math.floor(100000 + Math.random() * 900000));
  global._otpStore = global._otpStore || {};
  global._otpStore[cleanPhone] = { code, expires: Date.now() + 5 * 60 * 1000 };
  return res.json({ success: true, devOtp: code, message: `OTP Generated: ${code}` });
});

app.post('/api/otp/verify', (req, res) => {
  const cleanPhone = String(req.body.phone || '').replace(/\D/g, '').slice(-10);
  const code = String(req.body.code || '').trim();
  const role = req.body.role || 'visitor';

  if (role === 'admin') {
    const allowedAdmins = (process.env.ADMIN_PHONES || '9632712034,6364777959').split(',').map(p => p.trim());
    const adminPin = String(process.env.ADMIN_SECRET_PIN || '852963').trim();
    if (!allowedAdmins.includes(cleanPhone) || code !== adminPin) {
      return res.status(403).json({ error: 'Invalid Admin mobile number or Secret PIN!' });
    }
    const token = jwt.sign({ role: 'admin', phone: cleanPhone }, JWT_SECRET, { expiresIn: '12h' });
    return res.json({ success: true, token });
  }

  global._otpStore = global._otpStore || {};
  const record = global._otpStore[cleanPhone];
  if (!record) return res.status(400).json({ error: 'Please request a new OTP first.' });
  if (Date.now() > record.expires) {
    delete global._otpStore[cleanPhone];
    return res.status(400).json({ error: 'OTP expired. Request a new one.' });
  }
  if (record.code !== code) return res.status(400).json({ error: 'Invalid 6-digit OTP.' });

  delete global._otpStore[cleanPhone];
  const token = jwt.sign({ role, phone: cleanPhone }, JWT_SECRET, { expiresIn: '12h' });
  return res.json({ success: true, token });
});

app.post('/api/upload', (req, res) => {
  try {
    const { dataUrl, folder } = req.body || {};
    if (!dataUrl || !String(dataUrl).startsWith('data:image/')) {
      return res.status(400).json({ error: 'Valid image file required' });
    }
    const matches = String(dataUrl).match(/^data:image\/([a-zA-Z0-9+]+);base64,(.+)$/);
    if (!matches) return res.status(400).json({ error: 'Invalid image format' });

    const ext = matches[1] === 'jpeg' ? 'jpg' : matches[1];
    const buffer = Buffer.from(matches[2], 'base64');
    const safeSub = String(folder || 'general').replace(/[^a-z0-9_-]/gi, '');
    const targetDir = path.join(__dirname, 'public', 'uploads', safeSub);
    fs.mkdirSync(targetDir, { recursive: true });

    const fileName = `${Date.now()}-${crypto.randomInt(1000, 9999)}.${ext}`;
    fs.writeFileSync(path.join(targetDir, fileName), buffer);
    return res.json({ success: true, url: `/uploads/${safeSub}/${fileName}` });
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
});

app.get('/api/db', (req, res) => {
  return res.json(readDb());
});

app.post('/api/db/sync', (req, res) => {
  const current = readDb();
  const merged = { ...current, ...(req.body || {}), updatedAt: new Date().toISOString() };
  writeDb(merged);
  return res.json({ success: true, updatedAt: merged.updatedAt });
});

app.post('/api/auth/firebase-sms', async (req, res) => {
  try {
    const { idToken, role, phone } = req.body;
    if (!idToken) return res.status(400).json({ error: 'Missing Firebase ID token.' });

    const decoded = await admin.auth().verifyIdToken(idToken);
    const verifiedPhone = String(decoded.phone_number || phone || '').replace(/\D/g, '').slice(-10);

    if (role === 'admin') {
      const allowedAdmins = (process.env.ADMIN_PHONES || '9632712034,6364777959,7619279929,9731444704').split(',').map(p => p.trim());
      if (!allowedAdmins.includes(verifiedPhone)) {
        return res.status(403).json({ error: 'Access Denied.' });
      }
    }

    const token = jwt.sign({ role: role || 'visitor', phone: verifiedPhone }, JWT_SECRET, { expiresIn: '12h' });
    return res.json({ success: true, token, phone: verifiedPhone });
  } catch (err) {
    return res.status(401).json({ error: 'Invalid Firebase SMS token: ' + err.message });
  }
});

app.get('*', (req, res) => {
  res.sendFile(require('fs').existsSync(path.join(__dirname, 'dist', 'index.html')) ? path.join(__dirname, 'dist', 'index.html') : path.join(__dirname, 'public', 'index.html'));
});

const PORT = process.env.PORT || 5000;
// === PERMANENT FIRESTORE STATE SYNC ===
const fsDb = require('fs');
const pathDb = require('path');
const DB_FILE = pathDb.join(__dirname, 'database.json');

async function loadPermanentDB() {
  try {
    if (typeof admin !== 'undefined' && admin.apps && admin.apps.length) {
      const snap = await admin.firestore().collection('banjara_portal').doc('main_state').get();
      if (snap.exists && snap.data() && snap.data().payload) {
        const parsed = JSON.parse(snap.data().payload);
        fsDb.writeFileSync(DB_FILE, JSON.stringify(parsed, null, 2), 'utf8');
        console.log('[DB] Loaded permanent state from Firebase Firestore');
        return parsed;
      }
    }
  } catch (e) {
    console.error('[DB] Firestore load error:', e.message);
  }
  try {
    return JSON.parse(fsDb.readFileSync(DB_FILE, 'utf8'));
  } catch (e) {
    return {};
  }
}

async function savePermanentDB(dataObj) {
  try {
    fsDb.writeFileSync(DB_FILE, JSON.stringify(dataObj, null, 2), 'utf8');
  } catch (e) {}
  try {
    if (typeof admin !== 'undefined' && admin.apps && admin.apps.length) {
      await admin.firestore().collection('banjara_portal').doc('main_state').set({
        payload: JSON.stringify(dataObj),
        updatedAt: new Date().toISOString()
      });
      console.log('[DB] Saved permanent state to Firebase Firestore');
    } else {
      console.warn('[DB] WARNING: FIREBASE_PROJECT_ID not set — saved only to temporary Render disk!');
    }
  } catch (e) {
    console.error('[DB] Firestore save error:', e.message);
  }
}

app.get('/api/sync-state', async (req, res) => {
  const data = await loadPermanentDB();
  res.json({ success: true, state: data });
});

app.post('/api/sync-state', async (req, res) => {
  try {
    const incoming = req.body && req.body.state ? req.body.state : req.body;
    if (!incoming || typeof incoming !== 'object') {
      return res.status(400).json({ error: 'Invalid state payload' });
    }
    const existing = await loadPermanentDB();
    const merged = { ...existing, ...incoming };
    await savePermanentDB(merged);
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});
// === END PERMANENT FIRESTORE STATE SYNC ===

app.listen(PORT, () => {
  console.log(`Banjara Driving School Server running at http://localhost:${PORT}`);
});
