
/**
 * server.js
 * Single-file Express server with MongoDB (Mongoose), JWT, bcryptjs, nodemailer,
 * and a simple BlockDAG (BDAG) integration stub.
 *
 * Environment variables (see .env.example):
 * MONGO_URI, JWT_SECRET, EMAIL_USER, EMAIL_PASS, BDAG_API_URL, BDAG_API_KEY, PORT
 */
const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const nodemailer = require('nodemailer');
const fetch = require('node-fetch'); // for BDAG HTTP calls
const cors = require('cors');

require('dotenv').config();

const app = express();
app.use(express.json());
app.use(cors());

// Config from env
const MONGO_URI = process.env.MONGO_URI;
const JWT_SECRET = process.env.JWT_SECRET || 'change_this';
const EMAIL_USER = process.env.EMAIL_USER;
const EMAIL_PASS = process.env.EMAIL_PASS;
const BDAG_API_URL = process.env.BDAG_API_URL;
const BDAG_API_KEY = process.env.BDAG_API_KEY;

const PORT = process.env.PORT || 5000;

// --- Mongoose models ---
mongoose.connect(MONGO_URI, { useNewUrlParser: true, useUnifiedTopology: true })
  .then(()=> console.log('MongoDB connected'))
  .catch(err => {
    console.error('MongoDB connection error:', err);
    process.exit(1);
  });

const UserSchema = new mongoose.Schema({
  fullName: String,
  email: { type: String, unique: true, index: true },
  phoneNumber: String,
  passwordHash: String,
  role: { type: String, default: 'farmer' },
  verified: { type: Boolean, default: false },
  otp: { code: String, expiresAt: Date },
  createdAt: { type: Date, default: Date.now },
  bdagTxs: [{ type: Object }]
});
const User = mongoose.model('User', UserSchema);

// Nodemailer transporter (Gmail example)
let transporter = null;
if (EMAIL_USER && EMAIL_PASS) {
  transporter = nodemailer.createTransport({
    service: 'gmail',
    auth: { user: EMAIL_USER, pass: EMAIL_PASS }
  });
}

// Utility: send OTP email (or console)
async function sendOtpEmail(email, code) {
  const subject = 'ASDTS-BDAG Verification Code';
  const text = `Your verification code is: ${code}. It expires in 10 minutes.`;
  if (transporter) {
    await transporter.sendMail({ from: EMAIL_USER, to: email, subject, text });
    return true;
  }
  console.log('[Mock-email] To:', email, 'Subject:', subject, 'Text:', text);
  return true;
}

// Utility: BDAG stub - post a hash to BDAG network
async function postToBDAG(payload) {
  if (!BDAG_API_URL) {
    console.log('[BDAG MOCK] payload:', payload);
    return { success: true, txId: 'mock-tx-' + Date.now() };
  }
  try {
    const res = await fetch(BDAG_API_URL, {
      method: 'POST',
      headers: { 'Content-Type':'application/json', 'x-api-key': BDAG_API_KEY || '' },
      body: JSON.stringify(payload)
    });
    const data = await res.json();
    return data;
  } catch (err) {
    console.error('BDAG error', err);
    return { success: false, error: err.toString() };
  }
}

// Middleware: auth
function authMiddleware(req,res,next){
  const auth = req.headers.authorization;
  if (!auth) return res.status(401).json({message:'No token'});
  const token = auth.replace('Bearer ','');
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    next();
  } catch(err){
    return res.status(401).json({message:'Invalid token'});
  }
}

// --- Routes ---

// Register
app.post('/api/auth/register', async (req,res) => {
  try {
    const { email, password, fullName, phoneNumber, role } = req.body;
    if (!email || !password || !fullName) return res.status(400).json({message:'Missing fields'});
    const existing = await User.findOne({ email });
    if (existing) return res.status(400).json({message:'Email already registered'});
    const salt = await bcrypt.genSalt(10);
    const passwordHash = await bcrypt.hash(password, salt);
    const otpCode = Math.floor(1000 + Math.random()*9000).toString();
    const otpExpires = new Date(Date.now() + 10*60*1000); // 10 minutes

    const user = new User({ email, passwordHash, fullName, phoneNumber, role: role || 'farmer', verified:false, otp: { code: otpCode, expiresAt: otpExpires } });
    await user.save();

    // send OTP
    await sendOtpEmail(email, otpCode);

    return res.json({ message: 'Registered. Verification code sent to email.'});
  } catch(err){
    console.error(err);
    return res.status(500).json({message:'Server error'});
  }
});

// Login
app.post('/api/auth/login', async (req,res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) return res.status(400).json({message:'Missing fields'});
    const user = await User.findOne({ email });
    if (!user) return res.status(400).json({message:'Invalid credentials'});
    const ok = await bcrypt.compare(password, user.passwordHash);
    if (!ok) return res.status(400).json({message:'Invalid credentials'});
    if (!user.verified) return res.status(403).json({ message: 'Account not verified. Please check your email for the verification code.' });

    const token = jwt.sign({ id: user._id, email: user.email, role: user.role }, JWT_SECRET, { expiresIn: '7d' });
    return res.json({ token, role: user.role, fullName: user.fullName });
  } catch(err){
    console.error(err);
    return res.status(500).json({message:'Server error'});
  }
});

// Verify email (OTP)
app.post('/api/auth/verify-email', async (req,res) => {
  try {
    const { email, otp } = req.body;
    if (!email || !otp) return res.status(400).json({message:'Missing fields'});
    const user = await User.findOne({ email });
    if (!user) return res.status(400).json({message:'User not found'});
    if (user.verified) return res.status(400).json({message:'Already verified'});
    if (!user.otp || user.otp.code !== otp) return res.status(400).json({message:'Invalid code'});
    if (new Date() > user.otp.expiresAt) return res.status(400).json({message:'Code expired'});

    user.verified = true;
    user.otp = null;
    await user.save();

    const token = jwt.sign({ id: user._id, email: user.email, role: user.role }, JWT_SECRET, { expiresIn: '7d' });
    return res.json({ token, role: user.role, fullName: user.fullName });
  } catch(err){
    console.error(err);
    return res.status(500).json({message:'Server error'});
  }
});

// Resend OTP
app.post('/api/auth/resend-otp', async (req,res) => {
  try {
    const { email } = req.body;
    if (!email) return res.status(400).json({message:'Missing email'});
    const user = await User.findOne({ email });
    if (!user) return res.status(400).json({message:'User not found'});
    if (user.verified) return res.status(400).json({message:'Already verified'});

    const otpCode = Math.floor(1000 + Math.random()*9000).toString();
    const otpExpires = new Date(Date.now() + 10*60*1000); // 10 minutes

    user.otp = { code: otpCode, expiresAt: otpExpires };
    await user.save();

    await sendOtpEmail(email, otpCode);
    return res.json({ message: 'New verification code sent' });
  } catch(err){
    console.error(err);
    return res.status(500).json({message:'Server error'});
  }
});

// Forgot password - send reset code (we reuse OTP field)
app.post('/api/auth/forgot-password', async (req,res) => {
  try {
    const { email } = req.body;
    if (!email) return res.status(400).json({message:'Missing email'});
    const user = await User.findOne({ email });
    if (!user) return res.status(400).json({message:'User not found'});

    const otpCode = Math.floor(1000 + Math.random()*9000).toString();
    const otpExpires = new Date(Date.now() + 10*60*1000);

    user.otp = { code: otpCode, expiresAt: otpExpires };
    await user.save();

    await sendOtpEmail(email, otpCode);
    return res.json({ message: 'Password reset code sent to email' });
  } catch(err){
    console.error(err);
    return res.status(500).json({message:'Server error'});
  }
});

// Reset password (user submits email + code + new password)
app.post('/api/auth/reset-password', async (req,res) => {
  try {
    const { email, otp, password } = req.body;
    if (!email || !password) return res.status(400).json({message:'Missing fields'});
    const user = await User.findOne({ email });
    if (!user) return res.status(400).json({message:'User not found'});

    // If OTP provided, validate it; if user is verified and no OTP required, allow direct reset (depends on policy)
    if (user.otp) {
      if (!otp) return res.status(400).json({message:'Reset code required'});
      if (user.otp.code !== otp) return res.status(400).json({message:'Invalid reset code'});
      if (new Date() > user.otp.expiresAt) return res.status(400).json({message:'Reset code expired'});
    }

    const salt = await bcrypt.genSalt(10);
    user.passwordHash = await bcrypt.hash(password, salt);
    user.otp = null;
    await user.save();
    return res.json({ message: 'Password reset successful' });
  } catch(err){
    console.error(err);
    return res.status(500).json({message:'Server error'});
  }
});

// Simple endpoint to register a BDAG hash (file key) and store tx metadata
app.post('/api/bdag/store', authMiddleware, async (req,res) => {
  try {
    const { fileHash, meta } = req.body;
    if (!fileHash) return res.status(400).json({message:'Missing fileHash'});
    const payload = { fileHash, meta, timestamp: Date.now() };
    const result = await postToBDAG(payload);
    // save to user's record
    const user = await User.findById(req.user.id);
    user.bdagTxs = user.bdagTxs || [];
    user.bdagTxs.push({ payload, result });
    await user.save();
    return res.json({ message: 'Stored on BDAG', result });
  } catch(err){
    console.error(err);
    return res.status(500).json({message:'Server error'});
  }
});

// Auth check
app.get('/api/auth/me', authMiddleware, async (req,res)=> {
  const user = await User.findById(req.user.id).select('-passwordHash -otp');
  res.json({ user });
});

app.listen(PORT, ()=> console.log('Server running on port', PORT));
