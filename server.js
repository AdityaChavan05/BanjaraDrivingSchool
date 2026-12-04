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
app.use(express.static(path.join(__dirname, 'public')));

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

app.post('/api/otp/send', otpLimiter, async (req, res) => {
  const rawPhone = String(req.body.phone || '').replace(/\D/g, '').slice(-10);
  const role = String(req.body.role || 'visitor');
  const db = readDb();

  if (rawPhone.length !== 10) {
    return res.status(400).json({ error: 'Enter a valid 10-digit mobile number.' });
  }
  if (role === 'admin' && !ADMIN_PHONES.includes(rawPhone)) {
    return res.status(403).json({ error: 'This mobile number is not authorized for Admin access.' });
  }
  if (role === 'trainer') {
    const tr = (db.trainers || []).find(t => String(t.phone || '').replace(/\D/g, '').endsWith(rawPhone));
    if (!tr) return res.status(404).json({ error: 'Mobile number not registered under any Trainer.' });
  }
  if (role === 'student') {
    const stu = (db.students || []).find(s => String(s.phone || '').replace(/\D/g, '').endsWith(rawPhone));
    if (!stu) return res.status(404).json({ error: 'No enrolled student found with this mobile number.' });
  }

  const code = String(crypto.randomInt(100000, 999999));
  otpStore.set(rawPhone, { code, role, expiresAt: Date.now() + 3 * 60 * 1000, attempts: 0 });
  console.log(`[OTP] Role: ${role.toUpperCase()} | Mobile: +91-${rawPhone} | Code: ${code}`);

  if (process.env.FAST2SMS_API_KEY) {
    try {
      await fetch('https://www.fast2sms.com/dev/bulkV2', {
        method: 'POST',
        headers: { authorization: process.env.FAST2SMS_API_KEY, 'Content-Type': 'application/json' },
        body: JSON.stringify({ route: 'otp', variables_values: code, numbers: rawPhone })
      });
    } catch (e) {
      console.error('SMS Gateway Error:', e.message);
    }
  }

  return res.json({
    success: true,
    message: `6-digit OTP sent to +91-${rawPhone}`,
    devOtp: process.env.FAST2SMS_API_KEY ? undefined : code
  });
});

app.post('/api/otp/verify', otpLimiter, (req, res) => {
  const rawPhone = String(req.body.phone || '').replace(/\D/g, '').slice(-10);
  const code = String(req.body.code || '').trim();
  const role = String(req.body.role || 'visitor');

  const record = otpStore.get(rawPhone);
  if (!record) return res.status(400).json({ error: 'Please request a new OTP first.' });
  if (Date.now() > record.expiresAt) {
    otpStore.delete(rawPhone);
    return res.status(400).json({ error: 'OTP expired. Request a new OTP.' });
  }
  record.attempts += 1;
  if (record.attempts > 5) {
    otpStore.delete(rawPhone);
    return res.status(429).json({ error: 'Too many invalid attempts. Request a new OTP.' });
  }
  if (record.code !== code) {
    return res.status(401).json({ error: 'Incorrect 6-digit OTP.' });
  }

  otpStore.delete(rawPhone);
  const db = readDb();

  if (role === 'admin') {
    const token = jwt.sign({ role: 'admin', phone: rawPhone }, JWT_SECRET, { expiresIn: '12h' });
    return res.json({ success: true, role: 'admin', phone: rawPhone, token });
  }
  if (role === 'trainer') {
    const tr = (db.trainers || []).find(t => String(t.phone || '').replace(/\D/g, '').endsWith(rawPhone)) || db.trainers[0];
    const token = jwt.sign({ role: 'trainer', trainerId: tr.id, phone: rawPhone }, JWT_SECRET, { expiresIn: '12h' });
    return res.json({ success: true, role: 'trainer', trainer: tr, token });
  }
  if (role === 'student') {
    const stu = (db.students || []).find(s => String(s.phone || '').replace(/\D/g, '').endsWith(rawPhone));
    if (!stu) return res.status(404).json({ error: 'Student record not found.' });
    const token = jwt.sign({ role: 'student', studentId: stu.id, phone: rawPhone }, JWT_SECRET, { expiresIn: '12h' });
    return res.json({ success: true, role: 'student', student: stu, token });
  }

  const token = jwt.sign({ role: 'visitor', phone: rawPhone }, JWT_SECRET, { expiresIn: '12h' });
  return res.json({ success: true, role: 'visitor', phone: rawPhone, token });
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
        return res.status(403).json({ error: 'Mobile number not authorized for Admin.' });
      }
    }

    const token = jwt.sign({ role: role || 'visitor', phone: verifiedPhone }, JWT_SECRET, { expiresIn: '12h' });
    return res.json({ success: true, token, phone: verifiedPhone });
  } catch (err) {
    return res.status(401).json({ error: 'Invalid Firebase SMS token: ' + err.message });
  }
});

app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
  console.log(`Banjara Driving School Server running at http://localhost:${PORT}`);
});
