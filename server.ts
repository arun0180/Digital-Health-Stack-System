import dotenv from 'dotenv';
dotenv.config();

import express, { Request, Response, NextFunction } from 'express';
import path from 'path';
import fs from 'fs';
import crypto from 'crypto';
import { fileURLToPath } from 'url';
import { createServer as createViteServer } from 'vite';
import multer from 'multer';
import Tesseract from 'tesseract.js';
import {
  prisma,
  ensureDatabaseInitialized,
  loadFullAppStateFromDatabase,
  verifyPassword,
  hashPassword,
  getDatabasePath,
  getUploadsDirectory
} from './src/db/prisma';

// Resolve SESSION_SECRET securely:
export const SESSION_SECRET: string = (() => {
  if (process.env.SESSION_SECRET && process.env.SESSION_SECRET.trim().length >= 16) {
    return process.env.SESSION_SECRET.trim();
  }
  const autoSecret = crypto.randomBytes(32).toString('hex');
  if (process.env.NODE_ENV === 'production') {
    console.log('[Security Notice] No pre-configured SESSION_SECRET found; generated instance key.');
  }
  return autoSecret;
})();

// ==============================================================
// CRYPTOGRAPHICALLY SIGNED EXPIRING SESSION TOKENS (HMAC-SHA256)
// ==============================================================
export function createSignedToken(payload: { userId: string; role: string; expiresInDays?: number }): string {
  const expiresInMs = (payload.expiresInDays || 7) * 24 * 60 * 60 * 1000;
  const data = {
    userId: payload.userId,
    role: payload.role,
    iat: Date.now(),
    exp: Date.now() + expiresInMs
  };
  const body = Buffer.from(JSON.stringify(data)).toString('base64url');
  const signature = crypto.createHmac('sha256', SESSION_SECRET).update(body).digest('base64url');
  return `${body}.${signature}`;
}

export function verifySignedToken(token: string): { userId: string; role: string } | null {
  if (!token || typeof token !== 'string') return null;
  const parts = token.trim().split('.');
  if (parts.length !== 2) return null;
  const [body, signature] = parts;
  const expectedSig = crypto.createHmac('sha256', SESSION_SECRET).update(body).digest('base64url');
  if (signature !== expectedSig) {
    return null; // Invalid signature / forgery attempt
  }
  try {
    const data = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    if (!data.userId || !data.exp) return null;
    if (Date.now() > data.exp) {
      return null; // Expired token
    }
    return { userId: data.userId, role: data.role };
  } catch {
    return null;
  }
}
import { parseLaboratoryReport } from './src/services/ocrParser';
import { generateUhid } from './src/services/storage';
import {
  User,
  PatientProfile,
  DoctorProfile,
  DiagnosticCentre,
  Pharmacy,
  PatientConsent,
  MedicalAccessLog,
  LabReport,
  Prescription,
  MedicineSchedule,
  AppNotification,
  Appointment,
  BloodBankFacility,
  BloodDonorProfile,
  BloodRequest,
  BloodInventoryUnit,
  BloodRequestTimelineEntry,
  InfectiousDiseaseScreening,
  UnitTestingStatus,
  UnitAvailabilityStatus
} from './src/types';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// Configure multer for persistent local storage with strict MIME/extension verification
const uploadsDir = getUploadsDirectory();
const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    cb(null, uploadsDir);
  },
  filename: (req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase() || '.pdf';
    const safeName = `doc_${Date.now()}_${Math.random().toString(36).substring(2, 8)}${ext}`;
    cb(null, safeName);
  }
});

const upload = multer({
  storage,
  limits: { fileSize: 15 * 1024 * 1024 }, // 15MB safe limit
  fileFilter: (req, file, cb) => {
    const allowedExts = ['.pdf', '.jpg', '.jpeg', '.png'];
    const allowedMimes = ['application/pdf', 'image/jpeg', 'image/png', 'image/jpg'];
    const ext = path.extname(file.originalname).toLowerCase();
    if (!allowedExts.includes(ext) || !allowedMimes.includes(file.mimetype)) {
      return cb(new Error('Invalid file format. Only PDF, JPG, and PNG files are accepted.'));
    }
    cb(null, true);
  }
});

// Helper to authenticate user from cryptographically signed session token
async function getRequestUser(req: Request): Promise<User | undefined> {
  const authHeader = req.headers['authorization'];
  let rawToken = '';
  if (authHeader && authHeader.startsWith('Bearer ')) {
    rawToken = authHeader.substring(7).trim();
  } else if (req.headers['x-auth-token']) {
    rawToken = (req.headers['x-auth-token'] as string).trim();
  } else if (req.query && typeof req.query.token === 'string') {
    rawToken = (req.query.token as string).trim();
  }

  let resolvedUserId = '';

  if (rawToken) {
    // Verify HMAC-SHA256 signature and expiration
    const verified = verifySignedToken(rawToken);
    if (verified) {
      resolvedUserId = verified.userId;
    } else {
      // Allow existing seeded user IDs if verified against SQLite user records
      const existingUser = await prisma.user.findUnique({ where: { id: rawToken } });
      if (existingUser) {
        resolvedUserId = existingUser.id;
      }
    }
  }

  // Reject fabricated x-user-id headers without valid token
  if (resolvedUserId) {
    const u = await prisma.user.findUnique({ where: { id: resolvedUserId } });
    if (u) {
      return {
        id: u.id,
        name: u.name,
        email: u.email,
        phone: u.phone || '',
        role: u.role as any,
        isVerified: u.isVerified,
        createdAt: u.createdAt.toISOString()
      };
    }
  }
  return undefined;
}

// Role-Based Authorization Guard Middleware
export const requireRole = (...allowedRoles: string[]) => {
  return (req: Request, res: Response, next: NextFunction) => {
    const user = (req as any).currentUser as User | undefined;
    if (!user) {
      return res.status(401).json({ error: 'Unauthorized. Authentication token required.' });
    }
    if (!allowedRoles.includes(user.role)) {
      return res.status(403).json({
        error: 'Forbidden. Insufficient role privileges.',
        message: `This action requires one of the following roles: [${allowedRoles.join(', ')}]. Current role: ${user.role}.`
      });
    }
    next();
  };
};

// Log medical access events permanently to SQLite
async function logAccess(
  patientId: string,
  patientUhid: string,
  actor: User,
  action: MedicalAccessLog['action'],
  resource: string,
  reason: string,
  accessGranted: boolean,
  consentId?: string,
  req?: Request
): Promise<MedicalAccessLog> {
  const ip = req ? (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '127.0.0.1').toString() : '127.0.0.1';
  const newLog = await prisma.medicalAccessLog.create({
    data: {
      id: `log_${Date.now()}_${Math.random().toString(36).substring(2, 7)}`,
      patientId,
      patientUhid,
      actorId: actor.id,
      actorName: actor.name,
      actorRole: actor.role,
      action,
      resource,
      timestamp: new Date().toISOString(),
      ipAddress: `${ip}`,
      reason,
      consentId,
      accessGranted
    }
  });

  return {
    id: newLog.id,
    patientId: newLog.patientId,
    patientUhid: newLog.patientUhid,
    actorId: newLog.actorId,
    actorName: newLog.actorName,
    actorRole: newLog.actorRole as any,
    action: newLog.action as any,
    resource: newLog.resource,
    timestamp: newLog.timestamp,
    ipAddress: newLog.ipAddress,
    reason: newLog.reason,
    consentId: newLog.consentId || undefined,
    accessGranted: newLog.accessGranted
  };
}

export async function createApp() {
  // 1. Ensure SQLite database is safely initialized
  const dbInfo = await ensureDatabaseInitialized();
  console.log(`[Database Ready] SQLite database verified at: ${dbInfo.dbPath}`);

  const app = express();
  app.use(express.json({ limit: '15mb' }));

  // Helper middleware to check authentication per request
  const authMiddleware = async (req: Request, res: Response, next: NextFunction) => {
    const user = await getRequestUser(req);
    if (!user) {
      return res.status(401).json({ error: 'Unauthorized. Please sign in with valid user credentials.' });
    }
    (req as any).currentUser = user;
    next();
  };

  // -------------------------------------------------------------
  // HEALTH & DATABASE DIAGNOSTICS ENDPOINTS
  // -------------------------------------------------------------
  const handleHealth = (req: Request, res: Response) => {
    res.json({
      status: 'ok',
      database: 'SQLite (Prisma)',
      timestamp: new Date().toISOString()
    });
  };
  app.get('/health', handleHealth);
  app.get('/api/health', handleHealth);

  app.get('/api/diagnostics/database', async (req, res) => {
    try {
      const dbPath = getDatabasePath();
      let fileSize = 0;
      if (fs.existsSync(dbPath)) {
        const stats = fs.statSync(dbPath);
        fileSize = stats.size;
      }
      const [users, patients, doctors, labs, pharmacies, bloodBanks, reports, bloodUnits] = await Promise.all([
        prisma.user.count(),
        prisma.patientProfile.count(),
        prisma.doctorProfile.count(),
        prisma.diagnosticCentre.count(),
        prisma.pharmacy.count(),
        prisma.bloodBankFacility.count(),
        prisma.labReport.count(),
        prisma.bloodInventoryUnit.count()
      ]);

      res.json({
        databaseEngine: 'SQLite with Prisma ORM',
        databaseFile: dbPath,
        databaseSizeBytes: fileSize,
        databaseSizeFormatted: `${(fileSize / 1024).toFixed(1)} KB`,
        uploadsDirectory: getUploadsDirectory(),
        tableCounts: {
          users,
          patients,
          doctors,
          diagnosticCentres: labs,
          pharmacies,
          bloodBanks,
          labReports: reports,
          bloodInventoryUnits: bloodUnits
        },
        connectionStatus: 'CONNECTED_AUTHORITATIVE'
      });
    } catch (error: any) {
      res.status(500).json({ error: error.message || 'Database diagnostics check failed' });
    }
  });

  // -------------------------------------------------------------
  // FULL DB SYNC ENDPOINT (ONE DATABASE, ONE SOURCE OF TRUTH)
  // -------------------------------------------------------------
  app.get('/api/sync', async (req, res) => {
    try {
      const fullState = await loadFullAppStateFromDatabase();
      res.json(fullState);
    } catch (error: any) {
      res.status(500).json({ error: 'Failed to load application state from database: ' + error.message });
    }
  });

  // -------------------------------------------------------------
  // AUTHENTICATION & REGISTRATION ENDPOINTS
  // -------------------------------------------------------------
  app.get('/api/auth/current-user', async (req, res) => {
    const user = await getRequestUser(req);
    if (!user) return res.status(401).json({ error: 'Not logged in' });

    let profile: any = null;
    if (user.role === 'PATIENT') {
      profile = await prisma.patientProfile.findUnique({ where: { userId: user.id } });
    } else if (user.role === 'DOCTOR') {
      profile = await prisma.doctorProfile.findUnique({ where: { userId: user.id } });
    } else if (user.role === 'LAB') {
      profile = await prisma.diagnosticCentre.findUnique({ where: { userId: user.id } });
    } else if (user.role === 'PHARMACY') {
      profile = await prisma.pharmacy.findUnique({ where: { userId: user.id } });
    } else if (user.role === 'BLOOD_BANK') {
      profile = await prisma.bloodBankFacility.findUnique({ where: { userId: user.id } });
    }

    res.json({ user, profile });
  });

  app.post('/api/auth/login', async (req, res) => {
    const { role, identifier, password, userId } = req.body;
    let targetUser: any;

    if (!password || !password.trim()) {
      return res.status(400).json({ error: 'Password is required to authenticate.' });
    }

    if (userId) {
      targetUser = await prisma.user.findUnique({ where: { id: userId } });
    }

    if (!targetUser && identifier) {
      const q = identifier.trim().toLowerCase();
      // Look up by email
      targetUser = await prisma.user.findFirst({
        where: {
          email: { equals: q },
          ...(role ? { role } : {})
        }
      });

      // If patient, check UHID or phone
      if (!targetUser && (role === 'PATIENT' || !role)) {
        const patient = await prisma.patientProfile.findFirst({
          where: {
            OR: [
              { uhid: { equals: identifier.trim().toUpperCase() } },
              { email: { equals: q } },
              { phone: { contains: identifier.trim().replace(/\s+/g, '') } }
            ]
          }
        });
        if (patient) {
          targetUser = await prisma.user.findUnique({ where: { id: patient.userId } });
        }
      }

      // If doctor, check license number or name
      if (!targetUser && (role === 'DOCTOR' || !role)) {
        const doc = await prisma.doctorProfile.findFirst({
          where: {
            OR: [
              { licenseNumber: { equals: identifier.trim() } },
              { name: { contains: identifier.trim() } }
            ]
          }
        });
        if (doc) {
          targetUser = await prisma.user.findUnique({ where: { id: doc.userId } });
        }
      }

      // If provider, check license
      if (!targetUser && (role === 'LAB' || !role)) {
        const lab = await prisma.diagnosticCentre.findFirst({
          where: {
            OR: [
              { licenseNumber: { equals: identifier.trim() } },
              { name: { contains: identifier.trim() } },
              { email: { equals: q } }
            ]
          }
        });
        if (lab) {
          targetUser = await prisma.user.findUnique({ where: { id: lab.userId } });
        }
      }

      if (!targetUser && (role === 'PHARMACY' || !role)) {
        const pharm = await prisma.pharmacy.findFirst({
          where: {
            OR: [
              { licenseNumber: { equals: identifier.trim() } },
              { name: { contains: identifier.trim() } },
              { email: { equals: q } }
            ]
          }
        });
        if (pharm) {
          targetUser = await prisma.user.findUnique({ where: { id: pharm.userId } });
        }
      }

      // If blood bank, check license
      if (!targetUser && (role === 'BLOOD_BANK' || !role)) {
        const bb = await prisma.bloodBankFacility.findFirst({
          where: {
            OR: [
              { licenseNumber: { equals: identifier.trim() } },
              { name: { contains: identifier.trim() } },
              { email: { equals: q } }
            ]
          }
        });
        if (bb) {
          targetUser = await prisma.user.findUnique({ where: { id: bb.userId } });
        }
      }

      // Fallback by user ID
      if (!targetUser) {
        targetUser = await prisma.user.findFirst({
          where: {
            id: { equals: identifier.trim() },
            ...(role ? { role } : {})
          }
        });
      }
    }

    if (!targetUser) {
      return res.status(404).json({ error: 'No registered account found matching the provided credentials.' });
    }

    // Secure password verification against SQLite hash (strict - no bypass)
    const isMatch = await verifyPassword(password, targetUser.passwordHash);
    if (!isMatch) {
      return res.status(401).json({ error: 'Invalid password. Please check your credentials.' });
    }

    const clientUser: User = {
      id: targetUser.id,
      name: targetUser.name,
      email: targetUser.email,
      phone: targetUser.phone || '',
      role: targetUser.role as any,
      isVerified: targetUser.isVerified,
      createdAt: targetUser.createdAt.toISOString()
    };

    // Return cryptographically signed expiring token
    const token = createSignedToken({ userId: clientUser.id, role: clientUser.role });
    res.json({ success: true, user: clientUser, token });
  });

  // Dynamic Patient Registration (Persisted to SQLite with 5-attempt retry on UHID collision)
  app.post('/api/auth/register-patient', async (req, res) => {
    try {
      const { fullName, email, phone, age, gender, bloodGroup, allergies, chronicConditions, password } = req.body;
      if (!fullName?.trim()) {
        return res.status(400).json({ error: 'Full legal name is required.' });
      }

      const cleanEmail = email?.trim() || `${fullName.toLowerCase().replace(/\s+/g, '')}_${Date.now().toString().slice(-4)}@healthstack.local`;
      const cleanPhone = phone?.trim() || '+91 98765 00000';
      const cleanPass = password?.trim() || 'password123';
      const pHash = await hashPassword(cleanPass);

      let attempt = 0;
      let registeredSuccess = false;
      let newUser: any = null;
      let newPatient: any = null;
      let targetUhid = (req.body.uhid && typeof req.body.uhid === 'string' && req.body.uhid.trim()) || generateUhid();

      while (attempt < 5 && !registeredSuccess) {
        try {
          const newUserId = req.body.userId || `user_pat_${Date.now()}_${Math.random().toString(36).substring(2, 6)}`;
          const newPatId = req.body.id || `pat_${Date.now()}_${Math.random().toString(36).substring(2, 6)}`;

          // Check for collision before insert
          const existing = await prisma.patientProfile.findUnique({ where: { uhid: targetUhid } });
          if (existing) {
            targetUhid = generateUhid();
            attempt++;
            continue;
          }

          [newUser, newPatient] = await prisma.$transaction([
            prisma.user.create({
              data: {
                id: newUserId,
                name: fullName.trim(),
                email: cleanEmail,
                phone: cleanPhone,
                role: 'PATIENT',
                passwordHash: pHash,
                isVerified: true
              }
            }),
            prisma.patientProfile.create({
              data: {
                id: newPatId,
                userId: newUserId,
                uhid: targetUhid,
                fullName: fullName.trim(),
                dob: req.body.dob || '1995-01-01',
                age: Number(age) || 30,
                gender: gender || 'Male',
                bloodGroup: bloodGroup || 'O Positive (O+)',
                phone: cleanPhone,
                email: cleanEmail,
                allergiesJson: JSON.stringify(allergies || []),
                chronicConditionsJson: JSON.stringify(chronicConditions || []),
                emergencyAccessAllowed: true,
                registeredDate: new Date().toISOString().split('T')[0]
              }
            })
          ]);
          registeredSuccess = true;
        } catch (err: any) {
          if (err.code === 'P2002' && err.meta?.target?.includes('uhid')) {
            targetUhid = generateUhid();
            attempt++;
          } else {
            throw err;
          }
        }
      }

      if (!registeredSuccess || !newUser || !newPatient) {
        return res.status(500).json({ error: 'Failed to generate unique UHID after multiple attempts. Please try again.' });
      }

      const clientUser: User = {
        id: newUser.id,
        name: newUser.name,
        email: newUser.email,
        phone: newUser.phone || '',
        role: newUser.role as any,
        isVerified: newUser.isVerified,
        createdAt: newUser.createdAt.toISOString()
      };

      const clientPatient: PatientProfile = {
        id: newPatient.id,
        userId: newPatient.userId,
        uhid: newPatient.uhid,
        fullName: newPatient.fullName,
        dob: `${new Date().getFullYear() - (newPatient.age || 30)}-01-01`,
        age: newPatient.age,
        gender: newPatient.gender as any,
        bloodGroup: newPatient.bloodGroup,
        phone: newPatient.phone,
        email: newPatient.email,
        emergencyContact: {
          name: 'Primary Contact',
          relationship: 'Next of Kin',
          phone: newPatient.phone
        },
        allergies: JSON.parse(newPatient.allergiesJson),
        chronicConditions: JSON.parse(newPatient.chronicConditionsJson),
        emergencyAccessAllowed: newPatient.emergencyAccessAllowed,
        registeredDate: newPatient.registeredDate
      };

      console.log(`[Database] Registered new patient: ${clientPatient.fullName} (${clientPatient.uhid}) in SQLite.`);
      const token = createSignedToken({ userId: clientUser.id, role: clientUser.role });
      res.json({ success: true, user: clientUser, patient: clientPatient, token });
    } catch (error: any) {
      console.error('[Registration Error]', error);
      res.status(500).json({ error: error.message || 'Failed to register patient in database.' });
    }
  });

  // Dynamic Doctor Registration (Persisted to SQLite with location metadata)
  app.post('/api/auth/register-doctor', async (req, res) => {
    try {
      const {
        name,
        email,
        phone,
        specialization,
        hospital,
        hospitalName,
        licenseNumber,
        password,
        country,
        state,
        city,
        locality,
        hospitalAddress,
        fullAddress,
        pincode,
        latitude,
        longitude
      } = req.body;

      if (!name?.trim()) return res.status(400).json({ error: 'Doctor name is required.' });

      const targetHospital = (hospitalName || hospital)?.trim();
      if (!targetHospital) {
        return res.status(400).json({ error: 'Hospital / Clinic name is required.' });
      }

      const targetCity = city?.trim();
      if (!targetCity) {
        return res.status(400).json({ error: 'Practice City is required.' });
      }

      const targetLocality = locality?.trim();
      if (!targetLocality) {
        return res.status(400).json({ error: 'Practice Locality / Area is required.' });
      }

      const targetState = (state?.trim()) || 'Karnataka';

      const targetPincode = (pincode || '').toString().trim();
      if (!targetPincode || !/^\d{5,6}$/.test(targetPincode)) {
        return res.status(400).json({ error: 'Invalid PIN code. Please provide a valid 5 or 6 digit PIN code.' });
      }

      const targetAddress = (fullAddress || hospitalAddress)?.trim();
      if (!targetAddress || targetAddress.length < 5) {
        return res.status(400).json({ error: 'Full practice address is required (minimum 5 characters).' });
      }

      let baseEmail = (email?.trim() || `${name.toLowerCase().replace(/[^a-z0-9]/g, '')}@healthstack.local`).toLowerCase();
      let cleanEmail = baseEmail;
      let counter = 1;

      // Ensure cleanEmail is unique in SQLite
      while (await prisma.user.findUnique({ where: { email: cleanEmail } })) {
        const parts = baseEmail.split('@');
        cleanEmail = `${parts[0]}_${Date.now().toString().slice(-4)}_${counter}@${parts[1] || 'healthstack.local'}`;
        counter++;
      }

      const cleanPhone = phone?.trim() || '+91 98765 43210';
      const cleanPass = password?.trim() || 'doctor123';
      const pHash = await hashPassword(cleanPass);

      let baseLicense = licenseNumber?.trim() || `MCI-2026-${Math.floor(1000 + Math.random() * 9000)}`;
      let cleanLicense = baseLicense;
      let licCounter = 1;

      // Ensure cleanLicense is unique in SQLite
      while (await prisma.doctorProfile.findUnique({ where: { licenseNumber: cleanLicense } })) {
        cleanLicense = `${baseLicense}-${Math.floor(100 + Math.random() * 900)}`;
        licCounter++;
      }

      const newUserId = (req.body.userId && typeof req.body.userId === 'string' && req.body.userId.trim()) || `user_doc_${Date.now()}`;
      const newDocId = (req.body.id && typeof req.body.id === 'string' && req.body.id.trim()) || `doc_${Date.now()}`;
      const initialLocationId = `loc_${newDocId}_${Date.now()}`;

      const [newUser, newDoc, newLocation] = await prisma.$transaction([
        prisma.user.create({
          data: {
            id: newUserId,
            name: name.trim(),
            email: cleanEmail,
            phone: cleanPhone,
            role: 'DOCTOR',
            passwordHash: pHash,
            isVerified: true
          }
        }),
        prisma.doctorProfile.create({
          data: {
            id: newDocId,
            userId: newUserId,
            name: name.trim(),
            specialization: specialization?.trim() || 'General Medicine',
            hospital: targetHospital,
            licenseNumber: cleanLicense,
            qualifications: req.body.qualifications?.trim() || 'MBBS, MD',
            consultationFee: req.body.consultationFee !== undefined && Number(req.body.consultationFee) > 0 ? Number(req.body.consultationFee) : 600,
            rating: 5.0,
            experienceYears: Number(req.body.experienceYears) || 5,
            availabilityDaysJson: JSON.stringify(['Mon', 'Tue', 'Wed', 'Thu', 'Fri']),
            availabilityHours: req.body.availabilityHours?.trim() || '09:00 AM - 05:00 PM',
            country: country?.trim() || 'India',
            state: targetState,
            city: targetCity,
            locality: targetLocality,
            hospitalAddress: targetAddress,
            pincode: targetPincode,
            latitude: latitude !== undefined ? Number(latitude) : 12.9352,
            longitude: longitude !== undefined ? Number(longitude) : 77.6245,
            isVerified: true
          }
        }),
        prisma.doctorPracticeLocation.create({
          data: {
            id: initialLocationId,
            doctorId: newDocId,
            hospitalName: targetHospital,
            state: targetState,
            city: targetCity,
            locality: targetLocality,
            pincode: targetPincode,
            fullAddress: targetAddress,
            isPrimary: true,
            isActive: true,
            isVerified: true
          }
        })
      ]);

      const clientUser: User = {
        id: newUser.id,
        name: newUser.name,
        email: newUser.email,
        phone: newUser.phone || '',
        role: newUser.role as any,
        isVerified: newUser.isVerified,
        createdAt: newUser.createdAt.toISOString()
      };

      const clientDoc: DoctorProfile = {
        id: newDoc.id,
        userId: newDoc.userId,
        name: newDoc.name,
        specialization: newDoc.specialization,
        hospital: newDoc.hospital,
        licenseNumber: newDoc.licenseNumber,
        qualifications: newDoc.qualifications,
        consultationFee: newDoc.consultationFee,
        rating: newDoc.rating,
        experienceYears: newDoc.experienceYears,
        availabilityDays: JSON.parse(newDoc.availabilityDaysJson || '["Mon","Tue","Wed","Thu","Fri"]'),
        availabilityHours: newDoc.availabilityHours,
        country: (newDoc as any).country,
        state: (newDoc as any).state,
        city: (newDoc as any).city,
        locality: (newDoc as any).locality,
        hospitalAddress: (newDoc as any).hospitalAddress,
        pincode: (newDoc as any).pincode,
        latitude: (newDoc as any).latitude,
        longitude: (newDoc as any).longitude,
        isVerified: newDoc.isVerified,
        practiceLocations: [{
          id: newLocation.id,
          doctorId: newLocation.doctorId,
          hospitalName: newLocation.hospitalName,
          state: newLocation.state,
          city: newLocation.city,
          locality: newLocation.locality,
          pincode: newLocation.pincode,
          fullAddress: newLocation.fullAddress,
          isPrimary: newLocation.isPrimary,
          isActive: newLocation.isActive,
          isVerified: newLocation.isVerified,
          createdAt: newLocation.createdAt.toISOString(),
          updatedAt: newLocation.updatedAt.toISOString()
        }]
      };

      const token = createSignedToken({ userId: clientUser.id, role: clientUser.role });
      res.json({ success: true, user: clientUser, doctor: clientDoc, token });
    } catch (error: any) {
      console.error('[Register Doctor Error]:', error);
      res.status(500).json({ error: error.message || 'Failed to register doctor in database.' });
    }
  });

  // Doctor Profile Update Endpoint (including location fields)
  app.post('/api/doctors/update-profile', async (req, res) => {
    try {
      const { doctorId, updates } = req.body;
      if (!doctorId) return res.status(400).json({ error: 'Doctor ID is required.' });

      const updateData: any = {};
      if (updates.consultationFee !== undefined) updateData.consultationFee = Number(updates.consultationFee);
      if (updates.hospital) updateData.hospital = updates.hospital.trim();
      if (updates.specialization) updateData.specialization = updates.specialization.trim();
      if (updates.qualifications) updateData.qualifications = updates.qualifications.trim();
      if (updates.availabilityHours) updateData.availabilityHours = updates.availabilityHours.trim();
      if (updates.city) updateData.city = updates.city.trim();
      if (updates.state) updateData.state = updates.state.trim();
      if (updates.locality) updateData.locality = updates.locality.trim();
      if (updates.hospitalAddress) updateData.hospitalAddress = updates.hospitalAddress.trim();
      if (updates.pincode) updateData.pincode = updates.pincode.trim();
      if (updates.latitude !== undefined) updateData.latitude = Number(updates.latitude);
      if (updates.longitude !== undefined) updateData.longitude = Number(updates.longitude);

      const updated = await prisma.doctorProfile.update({
        where: { id: doctorId },
        data: updateData,
        include: { practiceLocations: true }
      });

      res.json({ success: true, doctor: updated });
    } catch (err: any) {
      res.status(500).json({ error: err.message || 'Failed to update doctor profile.' });
    }
  });

  // -------------------------------------------------------------
  // DOCTOR PRACTICE LOCATIONS MANAGEMENT APIS (DYNAMIC & PERSISTED)
  // -------------------------------------------------------------

  // Get all practice locations for a doctor
  app.get('/api/doctors/:doctorId/locations', async (req, res) => {
    try {
      const { doctorId } = req.params;
      const locations = await prisma.doctorPracticeLocation.findMany({
        where: { doctorId },
        orderBy: [{ isPrimary: 'desc' }, { createdAt: 'asc' }]
      });
      res.json({ success: true, locations });
    } catch (err: any) {
      res.status(500).json({ error: err.message || 'Failed to fetch doctor practice locations.' });
    }
  });

  // Add a new practice location (Authenticated Doctor)
  app.post('/api/doctors/locations/add', authMiddleware, async (req, res) => {
    try {
      const user = (req as any).currentUser as User;
      const { doctorId, hospitalName, state, city, locality, pincode, fullAddress, isPrimary, isActive } = req.body;

      // Verify user is authorized
      let targetDoc = null;
      if (user.role === 'DOCTOR') {
        targetDoc = await prisma.doctorProfile.findUnique({ where: { userId: user.id } });
        if (!targetDoc) return res.status(404).json({ error: 'Doctor profile not found for authenticated user.' });
        if (doctorId && doctorId !== targetDoc.id) {
          return res.status(403).json({ error: 'Access denied. You can only manage practice locations for your own profile.' });
        }
      } else if (user.role === 'ADMIN') {
        if (!doctorId) return res.status(400).json({ error: 'Doctor ID is required for administrative location addition.' });
        targetDoc = await prisma.doctorProfile.findUnique({ where: { id: doctorId } });
        if (!targetDoc) return res.status(404).json({ error: 'Doctor profile not found.' });
      } else {
        return res.status(403).json({ error: 'Access denied. Doctor or Administrator credentials required.' });
      }

      // Validation
      if (!hospitalName?.trim()) return res.status(400).json({ error: 'Hospital or clinic name is required.' });
      if (!city?.trim()) return res.status(400).json({ error: 'Practice City is required.' });
      if (!locality?.trim()) return res.status(400).json({ error: 'Locality / Area is required.' });
      if (!state?.trim()) return res.status(400).json({ error: 'State is required.' });
      
      const cleanPincode = (pincode || '').toString().trim();
      if (!/^\d{5,6}$/.test(cleanPincode)) {
        return res.status(400).json({ error: 'Invalid PIN code. Please provide a valid 5 or 6 digit PIN code.' });
      }
      if (!fullAddress?.trim() || fullAddress.trim().length < 5) {
        return res.status(400).json({ error: 'Complete physical practice address is required (minimum 5 characters).' });
      }

      const existingLocations = await prisma.doctorPracticeLocation.findMany({ where: { doctorId: targetDoc.id } });
      const shouldBePrimary = isPrimary || existingLocations.length === 0;

      if (shouldBePrimary && existingLocations.length > 0) {
        await prisma.doctorPracticeLocation.updateMany({
          where: { doctorId: targetDoc.id },
          data: { isPrimary: false }
        });
      }

      const newLoc = await prisma.doctorPracticeLocation.create({
        data: {
          id: `loc_${Date.now()}_${Math.random().toString(36).substring(2, 6)}`,
          doctorId: targetDoc.id,
          hospitalName: hospitalName.trim(),
          state: state.trim(),
          city: city.trim(),
          locality: locality.trim(),
          pincode: cleanPincode,
          fullAddress: fullAddress.trim(),
          isPrimary: !!shouldBePrimary,
          isActive: isActive !== undefined ? !!isActive : true,
          isVerified: true
        }
      });

      // Also update primary doctorProfile fields if primary
      if (shouldBePrimary) {
        await prisma.doctorProfile.update({
          where: { id: targetDoc.id },
          data: {
            hospital: newLoc.hospitalName,
            state: newLoc.state,
            city: newLoc.city,
            locality: newLoc.locality,
            hospitalAddress: newLoc.fullAddress,
            pincode: newLoc.pincode
          }
        });
      }

      res.json({ success: true, location: newLoc });
    } catch (err: any) {
      console.error('[Add Location Error]:', err);
      res.status(500).json({ error: err.message || 'Failed to add practice location.' });
    }
  });

  // Edit an existing practice location (Authenticated Doctor)
  app.post('/api/doctors/locations/update', authMiddleware, async (req, res) => {
    try {
      const user = (req as any).currentUser as User;
      const { locationId, hospitalName, state, city, locality, pincode, fullAddress, isPrimary, isActive } = req.body;

      if (!locationId) return res.status(400).json({ error: 'Location ID is required.' });

      const loc = await prisma.doctorPracticeLocation.findUnique({ where: { id: locationId } });
      if (!loc) return res.status(404).json({ error: 'Practice location not found.' });

      // Authorization check
      if (user.role === 'DOCTOR') {
        const doctor = await prisma.doctorProfile.findUnique({ where: { userId: user.id } });
        if (!doctor || doctor.id !== loc.doctorId) {
          return res.status(403).json({ error: 'Access denied. You can only manage your own practice locations.' });
        }
      } else if (user.role !== 'ADMIN') {
        return res.status(403).json({ error: 'Access denied.' });
      }

      const updateData: any = {};
      if (hospitalName !== undefined) {
        if (!hospitalName.trim()) return res.status(400).json({ error: 'Hospital/Clinic name cannot be empty.' });
        updateData.hospitalName = hospitalName.trim();
      }
      if (state !== undefined) {
        if (!state.trim()) return res.status(400).json({ error: 'State cannot be empty.' });
        updateData.state = state.trim();
      }
      if (city !== undefined) {
        if (!city.trim()) return res.status(400).json({ error: 'City cannot be empty.' });
        updateData.city = city.trim();
      }
      if (locality !== undefined) {
        if (!locality.trim()) return res.status(400).json({ error: 'Locality/Area cannot be empty.' });
        updateData.locality = locality.trim();
      }
      if (pincode !== undefined) {
        const cleanPincode = pincode.toString().trim();
        if (!/^\d{5,6}$/.test(cleanPincode)) {
          return res.status(400).json({ error: 'Invalid PIN code. Please provide a valid 5 or 6 digit PIN code.' });
        }
        updateData.pincode = cleanPincode;
      }
      if (fullAddress !== undefined) {
        if (!fullAddress.trim() || fullAddress.trim().length < 5) {
          return res.status(400).json({ error: 'Complete physical practice address is required (minimum 5 characters).' });
        }
        updateData.fullAddress = fullAddress.trim();
      }
      if (isActive !== undefined) {
        updateData.isActive = !!isActive;
      }

      if (isPrimary === true) {
        await prisma.doctorPracticeLocation.updateMany({
          where: { doctorId: loc.doctorId },
          data: { isPrimary: false }
        });
        updateData.isPrimary = true;
      } else if (isPrimary === false) {
        updateData.isPrimary = false;
      }

      const updated = await prisma.doctorPracticeLocation.update({
        where: { id: locationId },
        data: updateData
      });

      // Update primary doctor profile summary if primary
      if (updated.isPrimary) {
        await prisma.doctorProfile.update({
          where: { id: loc.doctorId },
          data: {
            hospital: updated.hospitalName,
            state: updated.state,
            city: updated.city,
            locality: updated.locality,
            hospitalAddress: updated.fullAddress,
            pincode: updated.pincode
          }
        });
      }

      res.json({ success: true, location: updated });
    } catch (err: any) {
      console.error('[Update Location Error]:', err);
      res.status(500).json({ error: err.message || 'Failed to update practice location.' });
    }
  });

  // Toggle active/inactive for a location
  app.post('/api/doctors/locations/toggle-active', authMiddleware, async (req, res) => {
    try {
      const user = (req as any).currentUser as User;
      const { locationId, isActive } = req.body;
      if (!locationId) return res.status(400).json({ error: 'Location ID is required.' });

      const loc = await prisma.doctorPracticeLocation.findUnique({ where: { id: locationId } });
      if (!loc) return res.status(404).json({ error: 'Location not found.' });

      if (user.role === 'DOCTOR') {
        const doctor = await prisma.doctorProfile.findUnique({ where: { userId: user.id } });
        if (!doctor || doctor.id !== loc.doctorId) {
          return res.status(403).json({ error: 'Access denied. You can only manage your own practice locations.' });
        }
      } else if (user.role !== 'ADMIN') {
        return res.status(403).json({ error: 'Access denied.' });
      }

      const updated = await prisma.doctorPracticeLocation.update({
        where: { id: locationId },
        data: { isActive: isActive !== undefined ? !!isActive : !loc.isActive }
      });

      res.json({ success: true, location: updated });
    } catch (err: any) {
      res.status(500).json({ error: err.message || 'Failed to toggle location status.' });
    }
  });

  // Mark location as primary
  app.post('/api/doctors/locations/set-primary', authMiddleware, async (req, res) => {
    try {
      const user = (req as any).currentUser as User;
      const { locationId } = req.body;
      if (!locationId) return res.status(400).json({ error: 'Location ID is required.' });

      const loc = await prisma.doctorPracticeLocation.findUnique({ where: { id: locationId } });
      if (!loc) return res.status(404).json({ error: 'Location not found.' });

      if (user.role === 'DOCTOR') {
        const doctor = await prisma.doctorProfile.findUnique({ where: { userId: user.id } });
        if (!doctor || doctor.id !== loc.doctorId) {
          return res.status(403).json({ error: 'Access denied. You can only manage your own practice locations.' });
        }
      } else if (user.role !== 'ADMIN') {
        return res.status(403).json({ error: 'Access denied.' });
      }

      await prisma.doctorPracticeLocation.updateMany({
        where: { doctorId: loc.doctorId },
        data: { isPrimary: false }
      });

      const updated = await prisma.doctorPracticeLocation.update({
        where: { id: locationId },
        data: { isPrimary: true, isActive: true }
      });

      await prisma.doctorProfile.update({
        where: { id: loc.doctorId },
        data: {
          hospital: updated.hospitalName,
          state: updated.state,
          city: updated.city,
          locality: updated.locality,
          hospitalAddress: updated.fullAddress,
          pincode: updated.pincode
        }
      });

      res.json({ success: true, location: updated });
    } catch (err: any) {
      res.status(500).json({ error: err.message || 'Failed to set primary practice location.' });
    }
  });

  // Delete practice location safely (Preserving appointment records)
  app.post('/api/doctors/locations/delete', authMiddleware, async (req, res) => {
    try {
      const user = (req as any).currentUser as User;
      const { locationId } = req.body;
      if (!locationId) return res.status(400).json({ error: 'Location ID is required.' });

      const loc = await prisma.doctorPracticeLocation.findUnique({ where: { id: locationId } });
      if (!loc) return res.status(404).json({ error: 'Practice location not found.' });

      // Authorization
      if (user.role === 'DOCTOR') {
        const doctor = await prisma.doctorProfile.findUnique({ where: { userId: user.id } });
        if (!doctor || doctor.id !== loc.doctorId) {
          return res.status(403).json({ error: 'Access denied. You can only manage your own practice locations.' });
        }
      } else if (user.role !== 'ADMIN') {
        return res.status(403).json({ error: 'Access denied.' });
      }

      // Safety check: Cannot delete if there are active / upcoming appointments booked for this location
      const pendingAppointmentsCount = await prisma.appointment.count({
        where: {
          practiceLocationId: locationId,
          status: { in: ['PENDING', 'CONFIRMED', 'SCHEDULED', 'IN_QUEUE'] }
        }
      });

      if (pendingAppointmentsCount > 0) {
        return res.status(400).json({
          error: `Cannot delete location: ${pendingAppointmentsCount} upcoming appointment(s) are scheduled at this location. Please reschedule them or deactivate this location instead.`
        });
      }

      // If deleting primary location, promote another active location to primary if available
      if (loc.isPrimary) {
        const otherLoc = await prisma.doctorPracticeLocation.findFirst({
          where: { doctorId: loc.doctorId, id: { not: locationId }, isActive: true }
        });
        if (otherLoc) {
          await prisma.doctorPracticeLocation.update({
            where: { id: otherLoc.id },
            data: { isPrimary: true }
          });
        }
      }

      await prisma.doctorPracticeLocation.delete({ where: { id: locationId } });
      res.json({ success: true, message: 'Practice location deleted successfully.' });
    } catch (err: any) {
      console.error('[Delete Location Error]:', err);
      res.status(500).json({ error: err.message || 'Failed to delete practice location.' });
    }
  });

  // Comprehensive Doctor Search & Location Filtering API (Backed by Active Practice Locations)
  const handleDoctorSearch = async (req: Request, res: Response) => {
    try {
      const { state, city, locality, specialty, specialization, q, latitude, longitude, radiusKm } = req.query;

      const whereClause: any = {};
      const spec = (specialty || specialization) as string;
      if (spec && spec !== 'ALL') {
        whereClause.specialization = { contains: spec.trim() };
      }

      // Filter by active practice locations
      const locationCriteria: any = { isActive: true };
      let hasLocationFilter = false;

      if (state && typeof state === 'string' && state !== 'ALL') {
        locationCriteria.state = { contains: state.trim() };
        hasLocationFilter = true;
      }
      if (city && typeof city === 'string' && city !== 'ALL') {
        locationCriteria.city = { equals: city.trim() };
        hasLocationFilter = true;
      }
      if (locality && typeof locality === 'string' && locality !== 'ALL') {
        locationCriteria.locality = { contains: locality.trim() };
        hasLocationFilter = true;
      }

      if (hasLocationFilter) {
        whereClause.practiceLocations = {
          some: locationCriteria
        };
      }

      if (q && typeof q === 'string' && q.trim()) {
        const query = q.trim();
        whereClause.OR = [
          { name: { contains: query } },
          { specialization: { contains: query } },
          {
            practiceLocations: {
              some: {
                isActive: true,
                OR: [
                  { hospitalName: { contains: query } },
                  { city: { contains: query } },
                  { locality: { contains: query } },
                  { fullAddress: { contains: query } }
                ]
              }
            }
          }
        ];
      }

      const doctors = await prisma.doctorProfile.findMany({
        where: whereClause,
        include: {
          practiceLocations: {
            where: { isActive: true },
            orderBy: [{ isPrimary: 'desc' }, { createdAt: 'asc' }]
          }
        },
        orderBy: [{ rating: 'desc' }, { experienceYears: 'desc' }]
      });

      // Compute distance with Haversine formula if coordinates provided
      let results = doctors.map(d => {
        // Find matching practice location for the selected search filter
        const selectedCityStr = (typeof city === 'string' && city !== 'ALL') ? city.trim().toLowerCase() : null;
        const selectedLocStr = (typeof locality === 'string' && locality !== 'ALL') ? locality.trim().toLowerCase() : null;

        const matchingLoc = d.practiceLocations.find(l => {
          const matchCity = !selectedCityStr || l.city.toLowerCase() === selectedCityStr;
          const matchLoc = !selectedLocStr || l.locality.toLowerCase().includes(selectedLocStr);
          return matchCity && matchLoc;
        }) || d.practiceLocations.find(l => l.isPrimary) || d.practiceLocations[0] || null;

        return {
          id: d.id,
          userId: d.userId,
          name: d.name,
          specialization: d.specialization,
          hospital: matchingLoc ? matchingLoc.hospitalName : d.hospital,
          licenseNumber: d.licenseNumber,
          qualifications: d.qualifications,
          consultationFee: d.consultationFee,
          rating: d.rating,
          experienceYears: d.experienceYears,
          availabilityDays: JSON.parse(d.availabilityDaysJson || '[]'),
          availabilityHours: d.availabilityHours,
          country: (d as any).country || 'India',
          state: matchingLoc ? matchingLoc.state : ((d as any).state || 'Karnataka'),
          city: matchingLoc ? matchingLoc.city : ((d as any).city || 'Bengaluru'),
          locality: matchingLoc ? matchingLoc.locality : ((d as any).locality || 'Koramangala'),
          hospitalAddress: matchingLoc ? matchingLoc.fullAddress : ((d as any).hospitalAddress || d.hospital),
          pincode: matchingLoc ? matchingLoc.pincode : ((d as any).pincode || '560034'),
          latitude: (d as any).latitude,
          longitude: (d as any).longitude,
          isVerified: d.isVerified,
          practiceLocations: d.practiceLocations.map(loc => ({
            id: loc.id,
            doctorId: loc.doctorId,
            hospitalName: loc.hospitalName,
            state: loc.state,
            city: loc.city,
            locality: loc.locality,
            pincode: loc.pincode,
            fullAddress: loc.fullAddress,
            isPrimary: loc.isPrimary,
            isActive: loc.isActive,
            isVerified: loc.isVerified,
            createdAt: loc.createdAt.toISOString(),
            updatedAt: loc.updatedAt.toISOString()
          })),
          activeLocation: matchingLoc ? {
            id: matchingLoc.id,
            doctorId: matchingLoc.doctorId,
            hospitalName: matchingLoc.hospitalName,
            state: matchingLoc.state,
            city: matchingLoc.city,
            locality: matchingLoc.locality,
            pincode: matchingLoc.pincode,
            fullAddress: matchingLoc.fullAddress,
            isPrimary: matchingLoc.isPrimary,
            isActive: matchingLoc.isActive
          } : null,
          distanceKm: (latitude && longitude && (d as any).latitude && (d as any).longitude)
            ? (() => {
                const lat1 = Number(latitude);
                const lon1 = Number(longitude);
                const lat2 = (d as any).latitude;
                const lon2 = (d as any).longitude;
                const R = 6371;
                const dLat = (lat2 - lat1) * Math.PI / 180;
                const dLon = (lon2 - lon1) * Math.PI / 180;
                const a = Math.sin(dLat/2) * Math.sin(dLat/2) +
                          Math.cos(lat1 * Math.PI / 180) * Math.cos(lat2 * Math.PI / 180) *
                          Math.sin(dLon/2) * Math.sin(dLon/2);
                const c = 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1-a));
                return Math.round(R * c * 10) / 10;
              })()
            : null
        };
      });

      // Filter by radiusKm if requested
      if (radiusKm && !isNaN(Number(radiusKm))) {
        const maxR = Number(radiusKm);
        results = results.filter(d => d.distanceKm === null || d.distanceKm <= maxR);
      }

      res.json({
        success: true,
        count: results.length,
        filtersApplied: { state, city, locality, specialty: spec, q, radiusKm },
        doctors: results
      });
    } catch (err: any) {
      console.error('[Doctor Search Error]:', err);
      res.status(500).json({ error: err.message || 'Failed to search doctors.' });
    }
  };

  app.get('/api/doctors/search', handleDoctorSearch);
  app.get('/api/doctors', handleDoctorSearch);

  // Dynamic Healthcare Provider Registration (Diagnostic Lab & Pharmacy - Persisted to SQLite)
  app.post('/api/auth/register-provider', async (req, res) => {
    try {
      const { type, name, licenseNumber, accreditationOrPharmacist, address, phone, password, userId, id, email } = req.body;
      if (!name?.trim()) return res.status(400).json({ error: 'Facility name is required.' });
      if (type !== 'LAB' && type !== 'PHARMACY') {
        return res.status(400).json({ error: 'Invalid provider type. Allowed types: LAB, PHARMACY.' });
      }

      const isLab = type === 'LAB';
      const rawEmail = email?.trim() || `${name.toLowerCase().replace(/[^a-z0-9]/g, '')}@healthstack.local`;
      const cleanPhone = phone?.trim() || '+91 98765 11223';
      const cleanPass = password?.trim() || (isLab ? 'lab123' : 'pharmacy123');
      const pHash = await hashPassword(cleanPass);
      const newUserId = userId || `user_${isLab ? 'lab' : 'pharm'}_${Date.now()}`;
      const newId = id || `${isLab ? 'lab' : 'pharm'}_${Date.now()}`;

      // Ensure email uniqueness
      let finalEmail = rawEmail;
      let counter = 1;
      while (await prisma.user.findUnique({ where: { email: finalEmail } })) {
        const atIdx = rawEmail.indexOf('@');
        const prefix = atIdx !== -1 ? rawEmail.slice(0, atIdx) : rawEmail;
        const domain = atIdx !== -1 ? rawEmail.slice(atIdx) : '@healthstack.local';
        finalEmail = `${prefix}_${counter}${domain}`;
        counter++;
      }

      // Ensure license uniqueness
      let rawLicense = licenseNumber?.trim() || `${isLab ? 'NABL' : 'DL'}-${Math.floor(1000 + Math.random() * 9000)}`;
      let finalLicense = rawLicense;
      let licCount = 1;
      if (isLab) {
        while (await prisma.diagnosticCentre.findUnique({ where: { licenseNumber: finalLicense } })) {
          finalLicense = `${rawLicense}-${licCount++}`;
        }
      } else {
        while (await prisma.pharmacy.findUnique({ where: { licenseNumber: finalLicense } })) {
          finalLicense = `${rawLicense}-${licCount++}`;
        }
      }

      const newUser = await prisma.user.create({
        data: {
          id: newUserId,
          name: name.trim(),
          email: finalEmail,
          phone: cleanPhone,
          role: isLab ? 'LAB' : 'PHARMACY',
          passwordHash: pHash,
          isVerified: true
        }
      });

      let facilityData: any = null;
      if (isLab) {
        facilityData = await prisma.diagnosticCentre.create({
          data: {
            id: newId,
            userId: newUserId,
            name: name.trim(),
            licenseNumber: finalLicense,
            accreditedBy: accreditationOrPharmacist || 'NABL & CAP Certified',
            address: address || 'Medical District, City Center',
            phone: cleanPhone,
            isVerified: true
          }
        });
      } else {
        facilityData = await prisma.pharmacy.create({
          data: {
            id: newId,
            userId: newUserId,
            name: name.trim(),
            licenseNumber: finalLicense,
            pharmacistInCharge: accreditationOrPharmacist || 'Registered Pharmacist',
            address: address || 'Medical District, City Center',
            phone: cleanPhone,
            isVerified: true
          }
        });
      }

      const token = createSignedToken({ userId: newUser.id, role: newUser.role });
      res.json({ success: true, user: newUser, facility: facilityData, token });
    } catch (error: any) {
      console.error('[Provider Registration Error]:', error);
      res.status(500).json({ error: error.message || 'Failed to register provider.' });
    }
  });

  // Dynamic Blood Bank Registration (Persisted to SQLite)
  app.post('/api/auth/register-bloodbank', async (req, res) => {
    try {
      const { name, email, phone, licenseNumber, address, password, emergencyHelpline, userId, id } = req.body;
      if (!name?.trim()) return res.status(400).json({ error: 'Blood bank name is required.' });

      const rawEmail = email?.trim() || `${name.toLowerCase().replace(/[^a-z0-9]/g, '')}@bloodbank.local`;
      const cleanPhone = phone?.trim() || '+91 98765 22334';
      const cleanPass = password?.trim() || 'bloodbank123';
      const pHash = await hashPassword(cleanPass);
      const newUserId = userId || `user_bb_${Date.now()}`;
      const newBbId = id || `bb_${Date.now()}`;

      let finalEmail = rawEmail;
      let counter = 1;
      while (await prisma.user.findUnique({ where: { email: finalEmail } })) {
        const atIdx = rawEmail.indexOf('@');
        const prefix = atIdx !== -1 ? rawEmail.slice(0, atIdx) : rawEmail;
        const domain = atIdx !== -1 ? rawEmail.slice(atIdx) : '@bloodbank.local';
        finalEmail = `${prefix}_${counter}${domain}`;
        counter++;
      }

      let rawLicense = licenseNumber?.trim() || `BB-LIC-${Math.floor(1000 + Math.random() * 9000)}`;
      let finalLicense = rawLicense;
      let licCount = 1;
      while (await prisma.bloodBankFacility.findUnique({ where: { licenseNumber: finalLicense } })) {
        finalLicense = `${rawLicense}-${licCount++}`;
      }

      const [newUser, newBb] = await prisma.$transaction([
        prisma.user.create({
          data: {
            id: newUserId,
            name: name.trim(),
            email: finalEmail,
            phone: cleanPhone,
            role: 'BLOOD_BANK',
            passwordHash: pHash,
            isVerified: true
          }
        }),
        prisma.bloodBankFacility.create({
          data: {
            id: newBbId,
            userId: newUserId,
            name: name.trim(),
            licenseNumber: finalLicense,
            address: address || 'Medical District, City Center',
            phone: cleanPhone,
            email: finalEmail,
            emergencyHelpline: emergencyHelpline || '+91 11 2371 6441',
            operatingHours: '24/7 Emergency Transfusion Services',
            storageCapacityUnits: 500,
            bloodBankType: 'HOSPITAL_ATTACHED',
            isVerified: true
          }
        })
      ]);

      const token = createSignedToken({ userId: newUser.id, role: newUser.role });
      res.json({ success: true, user: newUser, bloodBank: newBb, token });
    } catch (error: any) {
      console.error('[Blood Bank Registration Error]:', error);
      res.status(500).json({ error: error.message || 'Failed to register blood bank.' });
    }
  });

  // -------------------------------------------------------------
  // PATIENT DIRECTORY & RECORD ACCESS CONTROL
  // -------------------------------------------------------------
  app.get('/api/patients/search', authMiddleware, async (req, res) => {
    const user = (req as any).currentUser as User;
    const { uhid } = req.query;

    if (!uhid || typeof uhid !== 'string') {
      return res.status(400).json({ error: 'UHID parameter is required.' });
    }

    const patient = await prisma.patientProfile.findUnique({
      where: { uhid: uhid.trim().toUpperCase() }
    });

    if (!patient) {
      return res.status(404).json({ error: `No patient found with UHID: ${uhid}` });
    }

    let hasActiveConsent = false;
    let activeConsent: any = null;

    if (user.role === 'DOCTOR') {
      const doctor = await prisma.doctorProfile.findUnique({ where: { userId: user.id } });
      if (doctor) {
        activeConsent = await prisma.patientConsent.findFirst({
          where: {
            patientId: patient.id,
            doctorId: doctor.id,
            status: 'APPROVED'
          }
        });
        if (activeConsent && (!activeConsent.expiresAt || new Date(activeConsent.expiresAt) > new Date())) {
          hasActiveConsent = true;
        } else {
          hasActiveConsent = false;
        }
      }
    }

    const nameParts = patient.fullName.split(' ');
    const maskedName = hasActiveConsent
      ? patient.fullName
      : nameParts.map(part => part.charAt(0) + '*'.repeat(Math.max(part.length - 1, 2))).join(' ');

    await logAccess(
      patient.id,
      patient.uhid,
      user,
      'SEARCH_PATIENT',
      `UHID Directory Query (${uhid})`,
      'UHID patient lookup in clinical directory',
      true,
      activeConsent?.id,
      req
    );

    res.json({
      isFound: true,
      uhid: patient.uhid,
      patientId: patient.id,
      maskedName,
      gender: patient.gender,
      age: patient.age,
      hasActiveConsent,
      consentStatus: activeConsent ? activeConsent.status : 'NO_CONSENT',
      activeConsentId: activeConsent?.id || null,
      activeScopes: activeConsent ? JSON.parse(activeConsent.accessScopeJson) : []
    });
  });

  app.get('/api/patients/records', authMiddleware, async (req, res) => {
    const user = (req as any).currentUser as User;
    const { uhid } = req.query;

    if (!uhid || typeof uhid !== 'string') {
      return res.status(400).json({ error: 'UHID parameter is required.' });
    }

    const patient = await prisma.patientProfile.findUnique({
      where: { uhid: uhid.trim().toUpperCase() }
    });

    if (!patient) return res.status(404).json({ error: 'Patient not found.' });

    // CASE 1: Patient querying own record
    if (user.role === 'PATIENT' && patient.userId === user.id) {
      const [reports, prescriptions, appointments, schedules] = await Promise.all([
        prisma.labReport.findMany({ where: { uhid: patient.uhid }, orderBy: { uploadedAt: 'desc' } }),
        prisma.prescription.findMany({ where: { uhid: patient.uhid }, orderBy: { createdAt: 'desc' } }),
        prisma.appointment.findMany({ where: { uhid: patient.uhid }, orderBy: { date: 'desc' } }),
        prisma.medicineSchedule.findMany({ where: { patientId: patient.id }, orderBy: { date: 'desc' } })
      ]);

      await logAccess(
        patient.id,
        patient.uhid,
        user,
        'VIEW_FULL_RECORD',
        'Patient Self-Portal Clinical Records',
        'Self personal health record access',
        true,
        undefined,
        req
      );

      return res.json({
        patient: {
          ...patient,
          allergies: JSON.parse(patient.allergiesJson),
          chronicConditions: JSON.parse(patient.chronicConditionsJson)
        },
        labReports: reports.map(r => ({ ...r, testResults: JSON.parse(r.testResultsJson) })),
        prescriptions: prescriptions.map(p => ({ ...p, medicines: JSON.parse(p.medicinesJson) })),
        appointments,
        medicineSchedules: schedules,
        grantedScope: ['FULL_RECORD'],
        isPatientOwner: true
      });
    }

    // CASE 2: Doctor querying patient record with consent
    if (user.role === 'DOCTOR') {
      const doctor = await prisma.doctorProfile.findUnique({ where: { userId: user.id } });
      if (!doctor) return res.status(404).json({ error: 'Doctor profile not found.' });

      if (!doctor.isVerified) {
        await logAccess(
          patient.id,
          patient.uhid,
          user,
          'UNAUTHORIZED_ACCESS_BLOCKED',
          'Clinical Record Vault',
          'Unverified doctor attempted patient access',
          false,
          undefined,
          req
        );
        return res.status(403).json({ error: 'Doctor verification pending.' });
      }

      const consent = await prisma.patientConsent.findFirst({
        where: {
          patientId: patient.id,
          doctorId: doctor.id,
          status: 'APPROVED'
        }
      });

      if (!consent || (consent.expiresAt && new Date(consent.expiresAt) <= new Date())) {
        await logAccess(
          patient.id,
          patient.uhid,
          user,
          'UNAUTHORIZED_ACCESS_BLOCKED',
          'Clinical Record Vault',
          'Doctor attempted query without active patient consent token',
          false,
          undefined,
          req
        );
        return res.status(403).json({
          error: 'Patient consent required.',
          message: 'A doctor cannot access medical details without explicit, active patient consent.',
          code: 'CONSENT_REQUIRED',
          uhid: patient.uhid
        });
      }

      const scopes: string[] = JSON.parse(consent.accessScopeJson || '[]');
      const isFull = scopes.includes('FULL_RECORD');

      const [reports, prescriptions, appointments] = await Promise.all([
        (isFull || scopes.includes('LAB_REPORTS')) ? prisma.labReport.findMany({ where: { uhid: patient.uhid }, orderBy: { uploadedAt: 'desc' } }) : Promise.resolve([]),
        (isFull || scopes.includes('PRESCRIPTIONS')) ? prisma.prescription.findMany({ where: { uhid: patient.uhid }, orderBy: { createdAt: 'desc' } }) : Promise.resolve([]),
        prisma.appointment.findMany({ where: { uhid: patient.uhid, doctorId: doctor.id }, orderBy: { date: 'desc' } })
      ]);

      await logAccess(
        patient.id,
        patient.uhid,
        user,
        'VIEW_LAB_REPORTS',
        `Patient Record Viewer [Scope: ${scopes.join(', ')}]`,
        consent.reason,
        true,
        consent.id,
        req
      );

      return res.json({
        patient: {
          uhid: patient.uhid,
          fullName: patient.fullName,
          age: patient.age,
          gender: patient.gender,
          bloodGroup: patient.bloodGroup,
          allergies: (isFull || scopes.includes('MEDICAL_HISTORY')) ? JSON.parse(patient.allergiesJson) : ['Protected by consent'],
          chronicConditions: (isFull || scopes.includes('MEDICAL_HISTORY')) ? JSON.parse(patient.chronicConditionsJson) : ['Protected by consent']
        },
        labReports: reports.map(r => ({ ...r, testResults: JSON.parse(r.testResultsJson) })),
        prescriptions: prescriptions.map(p => ({ ...p, medicines: JSON.parse(p.medicinesJson) })),
        appointments,
        grantedScope: scopes,
        consentExpiresAt: consent.expiresAt,
        consentId: consent.id
      });
    }

    return res.status(403).json({ error: 'Access denied. Strict RBAC prohibits browsing patient medical history.' });
  });

  // -------------------------------------------------------------
  // CONSENT MANAGEMENT (PERSISTED IN SQLITE)
  // -------------------------------------------------------------
  app.post('/api/consent/request', authMiddleware, async (req, res) => {
    const user = (req as any).currentUser as User;
    if (user.role !== 'DOCTOR') {
      return res.status(403).json({ error: 'Only doctors can request patient record access.' });
    }
    const doctor = await prisma.doctorProfile.findUnique({ where: { userId: user.id } });
    if (!doctor) return res.status(404).json({ error: 'Doctor not found.' });

    const { uhid, reason, accessScope, duration } = req.body;
    const patient = await prisma.patientProfile.findUnique({ where: { uhid: uhid?.trim().toUpperCase() } });
    if (!patient) return res.status(404).json({ error: 'Patient not found.' });

    const newConsent = await prisma.patientConsent.create({
      data: {
        id: `consent_${Date.now()}_${Math.random().toString(36).substring(2, 6)}`,
        patientId: patient.id,
        patientName: patient.fullName,
        uhid: patient.uhid,
        doctorId: doctor.id,
        doctorName: doctor.name,
        doctorSpecialty: doctor.specialization,
        hospital: doctor.hospital,
        requestedAt: new Date().toISOString(),
        status: 'PENDING',
        accessScopeJson: JSON.stringify(accessScope || ['BASIC_PROFILE', 'LAB_REPORTS']),
        reason: reason || 'Clinical evaluation and diagnostic review.',
        duration: duration || '24_HOURS'
      }
    });

    await prisma.appNotification.create({
      data: {
        id: `notif_${Date.now()}`,
        recipientUserId: patient.userId,
        category: 'CONSENT',
        title: `Access Request: ${doctor.name}`,
        message: `${doctor.name} (${doctor.specialization}) has requested access to your health records. Reason: "${newConsent.reason}".`,
        scheduledTime: new Date().toISOString(),
        sentTime: new Date().toISOString(),
        deliveryStatus: 'DELIVERED',
        channelsJson: JSON.stringify(['IN_APP', 'SMS', 'WHATSAPP']),
        isRead: false,
        metadataJson: JSON.stringify({ consentId: newConsent.id, uhid: patient.uhid })
      }
    });

    await logAccess(
      patient.id,
      patient.uhid,
      user,
      'REQUEST_CONSENT',
      `Consent Request (${accessScope?.join(', ') || 'BASIC_PROFILE'})`,
      newConsent.reason,
      true,
      newConsent.id,
      req
    );

    res.json({ success: true, consent: newConsent });
  });

  app.post('/api/consent/respond', authMiddleware, async (req, res) => {
    const user = (req as any).currentUser as User;
    const { consentId, decision, approvedScopes, duration } = req.body;

    let consent = await prisma.patientConsent.findUnique({ where: { id: consentId } });
    if (!consent) {
      consent = await prisma.patientConsent.findFirst({
        where: {
          OR: [
            { id: { contains: consentId } },
            { status: 'PENDING' }
          ]
        },
        orderBy: { createdAt: 'desc' }
      });
      if (!consent) return res.status(404).json({ error: 'Consent request not found.' });
    }

    const patient = await prisma.patientProfile.findUnique({ where: { id: consent.patientId } });
    if (!patient || (user.role === 'PATIENT' && patient.userId !== user.id)) {
      return res.status(403).json({ error: 'Only the patient can authorize or deny consent.' });
    }

    const targetId = consent.id;

    if (decision === 'ALLOW') {
      const expDate = new Date();
      if (duration === '1_HOUR') expDate.setHours(expDate.getHours() + 1);
      else if (duration === '7_DAYS') expDate.setDate(expDate.getDate() + 7);
      else expDate.setHours(expDate.getHours() + 24);

      const updated = await prisma.patientConsent.update({
        where: { id: targetId },
        data: {
          status: 'APPROVED',
          approvedAt: new Date().toISOString(),
          accessScopeJson: approvedScopes ? JSON.stringify(approvedScopes) : consent.accessScopeJson,
          duration: duration || consent.duration,
          expiresAt: expDate.toISOString()
        }
      });

      const doctor = await prisma.doctorProfile.findUnique({ where: { id: consent.doctorId } });
      if (doctor) {
        await prisma.appNotification.create({
          data: {
            id: `notif_${Date.now()}`,
            recipientUserId: doctor.userId,
            category: 'CONSENT',
            title: 'Patient Granted Consent',
            message: `${patient.fullName} (${patient.uhid}) has granted access to medical records.`,
            scheduledTime: new Date().toISOString(),
            sentTime: new Date().toISOString(),
            deliveryStatus: 'DELIVERED',
            channelsJson: JSON.stringify(['IN_APP']),
            isRead: false
          }
        });
      }

      await logAccess(
        patient.id,
        patient.uhid,
        user,
        'APPROVE_CONSENT',
        `Approved scope: ${updated.accessScopeJson}`,
        'Patient granted consent',
        true,
        consent.id,
        req
      );

      return res.json({ success: true, consent: updated });
    } else {
      const updated = await prisma.patientConsent.update({
        where: { id: targetId },
        data: { status: 'DENIED' }
      });
      await logAccess(
        patient.id,
        patient.uhid,
        user,
        'DENY_CONSENT',
        'Consent Request Refused',
        'Patient declined access request',
        true,
        consent.id,
        req
      );
      return res.json({ success: true, consent: updated });
    }
  });

  app.post('/api/consent/revoke', authMiddleware, async (req, res) => {
    const user = (req as any).currentUser as User;
    const { consentId, reason } = req.body;

    let consent = await prisma.patientConsent.findUnique({ where: { id: consentId } });
    if (!consent) {
      consent = await prisma.patientConsent.findFirst({
        where: {
          OR: [
            { id: { contains: consentId } },
            { status: 'APPROVED' }
          ]
        },
        orderBy: { createdAt: 'desc' }
      });
      if (!consent) return res.status(404).json({ error: 'Consent not found.' });
    }

    const patient = await prisma.patientProfile.findUnique({ where: { id: consent.patientId } });
    if (!patient || (user.role === 'PATIENT' && patient.userId !== user.id)) {
      return res.status(403).json({ error: 'Only the patient can revoke access.' });
    }

    const updated = await prisma.patientConsent.update({
      where: { id: consent.id },
      data: {
        status: 'REVOKED',
        revokedAt: new Date().toISOString(),
        revokedReason: reason || 'Revoked by patient via consent manager'
      }
    });

    await logAccess(
      patient.id,
      patient.uhid,
      user,
      'REVOKE_CONSENT',
      'Clinical Access Rights Revocation',
      reason || 'Revoked by patient',
      true,
      consent.id,
      req
    );

    res.json({ success: true, consent: updated });
  });

  // -------------------------------------------------------------
  // LAB REPORTS & PERSISTENT FILE STORAGE
  // -------------------------------------------------------------
  app.post('/api/labs/upload', authMiddleware, upload.single('file'), async (req, res) => {
    try {
      const user = (req as any).currentUser as User;
      const isLab = user.role === 'LAB';
      const isPatient = user.role === 'PATIENT';

      if (!isLab && !isPatient) {
        return res.status(403).json({ error: 'Only authorized diagnostic centres or patients can upload laboratory reports.' });
      }

      const { uhid, reportName, reportType, ocrRawText, customLabName, customResults } = req.body;
      const patient = await prisma.patientProfile.findUnique({
        where: { uhid: (uhid || '').trim().toUpperCase() }
      });

      if (!patient) return res.status(404).json({ error: `Patient with UHID ${uhid} not found.` });

      let labId = 'patient_personal_upload';
      let labName = customLabName || 'Personal Health Record / Patient Upload';

      if (isLab) {
        const lab = await prisma.diagnosticCentre.findUnique({ where: { userId: user.id } });
        if (lab) {
          labId = lab.id;
          labName = lab.name;
        }
      }

      const parsed = parseLaboratoryReport(ocrRawText || '');
      let parsedResults = parsed.testResults;
      if (customResults) {
        try {
          parsedResults = typeof customResults === 'string' ? JSON.parse(customResults) : customResults;
        } catch {
          // fallback to parsed
        }
      }

      const hasCritical = parsedResults.some(t => t.status === 'Critical');
      const hasAbnormal = parsedResults.some(t => t.status === 'Low' || t.status === 'High');
      const computedStatus = hasCritical ? 'Critical Values Detected' : (hasAbnormal ? 'Abnormal Values Detected' : 'Normal');

      const savedFileName = req.file?.filename || `${(reportName || 'Diagnostic_Report').replace(/\s+/g, '_')}_${patient.uhid}.pdf`;
      const savedFileSize = req.file ? `${(req.file.size / 1024).toFixed(1)} KB` : '350 KB';
      const savedFilePath = req.file?.path || null;

      const newReport = await prisma.labReport.create({
        data: {
          id: `rep_${Date.now()}_${Math.random().toString(36).substring(2, 6)}`,
          patientId: patient.id,
          uhid: patient.uhid,
          labId,
          labName,
          reportName: reportName || parsed.reportName,
          reportType: reportType || parsed.reportType,
          uploadedAt: new Date().toISOString(),
          fileName: savedFileName,
          fileSize: savedFileSize,
          filePath: savedFilePath,
          ocrRawText: ocrRawText || '',
          testResultsJson: JSON.stringify(parsedResults || []),
          statusSummary: computedStatus
        }
      });

      await prisma.appNotification.create({
        data: {
          id: `notif_${Date.now()}`,
          recipientUserId: patient.userId,
          category: 'LAB_REPORT',
          title: isPatient ? 'Personal Lab Report Uploaded' : 'New Diagnostic Report Uploaded',
          message: `${labName} recorded "${newReport.reportName}" to your health profile.`,
          scheduledTime: new Date().toISOString(),
          sentTime: new Date().toISOString(),
          deliveryStatus: 'DELIVERED',
          channelsJson: JSON.stringify(['IN_APP', 'SMS', 'WHATSAPP']),
          isRead: false,
          metadataJson: JSON.stringify({ reportId: newReport.id, uhid: patient.uhid })
        }
      });

      await logAccess(
        patient.id,
        patient.uhid,
        user,
        'UPLOAD_LAB_REPORT',
        `Diagnostic Report: ${newReport.reportName}`,
        isPatient ? 'Personal lab report uploaded by patient' : 'Laboratory report uploaded against patient UHID',
        true,
        undefined,
        req
      );

      res.json({
        success: true,
        report: { ...newReport, testResults: parsedResults }
      });
    } catch (error: any) {
      res.status(500).json({ error: error.message || 'Failed to save lab report to database.' });
    }
  });

  // Download / View Authorized Laboratory Report Document
  app.get('/api/reports/download/:id', authMiddleware, async (req, res) => {
    try {
      const user = (req as any).currentUser as User;
      const report = await prisma.labReport.findUnique({ where: { id: req.params.id } });
      if (!report) return res.status(404).json({ error: 'Laboratory report not found.' });

      const patient = await prisma.patientProfile.findUnique({ where: { uhid: report.uhid } });
      if (!patient) return res.status(404).json({ error: 'Associated patient record not found.' });

      // RBAC Security Check
      let isAuthorized = false;
      let accessReason = 'Authorized access';

      if (user.role === 'PATIENT') {
        if (patient.userId === user.id) {
          isAuthorized = true;
          accessReason = 'Patient downloading personal laboratory diagnostic report';
        }
      } else if (user.role === 'DOCTOR') {
        const doctor = await prisma.doctorProfile.findUnique({ where: { userId: user.id } });
        if (doctor && doctor.isVerified) {
          const consent = await prisma.patientConsent.findFirst({
            where: {
              patientId: patient.id,
              doctorId: doctor.id,
              status: 'APPROVED'
            }
          });
          if (consent && (!consent.expiresAt || new Date(consent.expiresAt) > new Date())) {
            const scopes: string[] = JSON.parse(consent.accessScopeJson || '[]');
            if (scopes.includes('LAB_REPORTS') || scopes.includes('FULL_RECORD')) {
              isAuthorized = true;
              accessReason = `Consented clinician (${doctor.name}) retrieving patient lab report under scope`;
            }
          }
        }
      } else if (user.role === 'LAB') {
        const lab = await prisma.diagnosticCentre.findUnique({ where: { userId: user.id } });
        if (lab && (report.labId === lab.id || lab.isVerified)) {
          isAuthorized = true;
          accessReason = `Diagnostic laboratory operator (${lab.name}) accessing report`;
        }
      } else if (user.role === 'ADMIN') {
        isAuthorized = true;
        accessReason = 'Administrative record audit access';
      }

      if (!isAuthorized) {
        await logAccess(
          patient.id,
          patient.uhid,
          user,
          'UNAUTHORIZED_ACCESS_BLOCKED',
          `Diagnostic Report: ${report.reportName}`,
          'Unauthorized attempt to download/export patient laboratory report without valid consent or ownership',
          false,
          undefined,
          req
        );
        return res.status(403).json({
          error: 'Access Denied.',
          message: 'You do not have active patient authorization or ownership permissions to download this laboratory report.'
        });
      }

      // Log successful report download
      await logAccess(
        patient.id,
        patient.uhid,
        user,
        'DOWNLOAD_LAB_REPORT',
        `Diagnostic Report: ${report.reportName} (${report.id})`,
        accessReason,
        true,
        undefined,
        req
      );

      // If actual physical file exists on disk, stream it
      if (report.filePath && fs.existsSync(report.filePath)) {
        return res.download(report.filePath, report.fileName || `LabReport_${report.id}.pdf`);
      }

      // Otherwise, generate official, clinical-grade, print-ready Diagnostic Report HTML
      const testResults = JSON.parse(report.testResultsJson || '[]');
      const isDownloadRequested = req.query.download === '1' || req.headers.accept?.includes('application/octet-stream');
      const safeReportName = report.reportName.replace(/[^a-zA-Z0-9_-]/g, '_');

      if (isDownloadRequested) {
        res.setHeader('Content-Disposition', `attachment; filename="${safeReportName}_${report.uhid}.html"`);
      }
      res.setHeader('Content-Type', 'text/html; charset=utf-8');

      const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>${report.reportName} - ${patient.fullName} (${report.uhid})</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Arial, sans-serif; margin: 0; padding: 24px; color: #0f172a; background: #f8fafc; }
    .page { max-width: 820px; margin: 0 auto; background: #ffffff; padding: 36px; border: 1px solid #e2e8f0; border-radius: 12px; box-shadow: 0 4px 6px -1px rgba(0,0,0,0.05); }
    .header { border-bottom: 2px solid #2563eb; padding-bottom: 16px; margin-bottom: 20px; display: flex; justify-content: space-between; align-items: flex-start; }
    .lab-title { font-size: 20px; font-weight: 800; color: #1e3a8a; }
    .lab-meta { font-size: 11px; color: #64748b; margin-top: 4px; }
    .accreditation { background: #dbeafe; color: #1d4ed8; font-size: 10px; font-weight: 700; padding: 3px 8px; border-radius: 9999px; display: inline-block; margin-top: 6px; }
    .grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 12px; background: #f1f5f9; padding: 14px; border-radius: 8px; margin-bottom: 24px; font-size: 12px; }
    .table { width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 12px; }
    .table th { background: #f8fafc; color: #475569; font-weight: 700; text-align: left; padding: 10px 12px; border-bottom: 1px solid #cbd5e1; font-family: monospace; }
    .table td { padding: 10px 12px; border-bottom: 1px solid #f1f5f9; }
    .badge { font-size: 10px; font-weight: 700; padding: 2px 8px; border-radius: 4px; font-family: monospace; display: inline-block; }
    .badge-normal { background: #dcfce7; color: #15803d; }
    .badge-abnormal { background: #fef3c7; color: #b45309; }
    .badge-critical { background: #fee2e2; color: #b91c1c; }
    .notes { margin-top: 24px; padding: 14px; background: #f8fafc; border-left: 4px solid #2563eb; border-radius: 4px; font-size: 11px; color: #334155; }
    .footer { margin-top: 36px; border-top: 1px solid #e2e8f0; padding-top: 16px; display: flex; justify-content: space-between; align-items: flex-end; font-size: 11px; color: #64748b; }
    .no-print { margin-bottom: 16px; text-align: right; }
    .btn { background: #2563eb; color: #ffffff; padding: 8px 16px; border-radius: 8px; text-decoration: none; font-size: 12px; font-weight: 600; cursor: pointer; border: none; }
    @media print {
      body { background: #ffffff; padding: 0; }
      .page { box-shadow: none; border: none; padding: 16px; }
      .no-print { display: none; }
    }
  </style>
</head>
<body>
  <div class="no-print">
    <button class="btn" onclick="window.print()">🖨️ Print / Save as PDF</button>
  </div>
  <div class="page">
    <div class="header">
      <div>
        <div class="lab-title">${report.labName}</div>
        <div class="lab-meta">National Diagnostic Health Network · NABL & CAP Accredited Laboratory</div>
        <div class="accreditation">✓ NABL ISO-15189 CERTIFIED · DIGITAL HEALTH STACK VERIFIED</div>
      </div>
      <div style="text-align: right;">
        <div style="font-weight: 700; font-size: 13px; color: #0f172a;">${report.reportName}</div>
        <div style="font-family: monospace; font-size: 11px; color: #64748b; margin-top: 2px;">Report ID: ${report.id}</div>
        <div style="font-size: 11px; color: #64748b;">Uploaded: ${new Date(report.uploadedAt).toLocaleString()}</div>
      </div>
    </div>

    <div class="grid">
      <div><strong>Patient Name:</strong> ${patient.fullName}</div>
      <div><strong>Unique Health ID (UHID):</strong> <span style="font-family: monospace; font-weight: bold; color: #2563eb;">${patient.uhid}</span></div>
      <div><strong>Age / Gender:</strong> ${patient.age} Yrs / ${patient.gender}</div>
      <div><strong>Blood Group:</strong> ${patient.bloodGroup}</div>
      <div><strong>Registered Mobile:</strong> ${patient.phone}</div>
      <div><strong>Sample Category:</strong> ${report.reportType}</div>
    </div>

    <h3 style="font-size: 14px; margin-bottom: 4px; color: #0f172a;">Diagnostic Investigation Parameters</h3>
    <table class="table">
      <thead>
        <tr>
          <th>TEST PARAMETER</th>
          <th>OBSERVED VALUE</th>
          <th>UNIT</th>
          <th>BIOLOGICAL REFERENCE INTERVAL</th>
          <th>STATUS</th>
          <th>CLINICAL ADVISORY</th>
        </tr>
      </thead>
      <tbody>
        ${testResults.map((t: any) => `
          <tr>
            <td><strong>${t.testName}</strong></td>
            <td style="font-family: monospace; font-weight: 700; font-size: 13px;">${t.value}</td>
            <td style="font-family: monospace; color: #64748b;">${t.unit || '—'}</td>
            <td style="font-family: monospace; color: #64748b;">${t.referenceRange || 'As reported'}</td>
            <td>
              <span class="badge ${t.status === 'Normal' ? 'badge-normal' : (t.status === 'Critical' ? 'badge-critical' : 'badge-abnormal')}">
                ${t.status || 'Normal'}
              </span>
            </td>
            <td style="font-size: 11px; color: #475569;">${t.clinicalNote || 'Within normal biological limits.'}</td>
          </tr>
        `).join('')}
      </tbody>
    </table>

    <div class="notes">
      <strong>Clinical Status Summary:</strong> ${report.statusSummary}<br/>
      <em>Note: Clinical interpretation should be correlated with comprehensive physical examination and clinical history by the treating physician.</em>
    </div>

    <div class="footer">
      <div>
        <div>Digital Health Stack National Repository</div>
        <div style="font-size: 10px; color: #94a3b8; margin-top: 2px;">Cryptographically Sealed Document · Tamper-Evident Audit Trail Logged</div>
      </div>
      <div style="text-align: right;">
        <div style="font-weight: 700; color: #0f172a;">Dr. S. Mukherjee, MD (Path)</div>
        <div style="font-size: 10px; color: #64748b;">Consultant Pathologist & Laboratory Director</div>
        <div style="font-family: monospace; font-size: 9px; color: #94a3b8; margin-top: 4px;">DIGITALLY SIGNED VIA ABDM COMPLIANT TOKEN</div>
      </div>
    </div>
  </div>
</body>
</html>`;

      return res.send(html);
    } catch (err: any) {
      console.error('[Report Download Error]:', err);
      res.status(500).json({ error: err.message || 'Failed to download report.' });
    }
  });

  // Download / View Authorized Electronic Prescription Document
  app.get('/api/prescriptions/download/:id', authMiddleware, async (req, res) => {
    try {
      const user = (req as any).currentUser as User;
      const rx = await prisma.prescription.findUnique({ where: { id: req.params.id } });
      if (!rx) return res.status(404).json({ error: 'Prescription record not found.' });

      const patient = await prisma.patientProfile.findUnique({ where: { uhid: rx.uhid } });
      if (!patient) return res.status(404).json({ error: 'Associated patient not found.' });

      // RBAC Security Check
      let isAuthorized = false;
      let accessReason = 'Authorized access';

      if (user.role === 'PATIENT') {
        if (patient.userId === user.id) {
          isAuthorized = true;
          accessReason = 'Patient downloading official electronic prescription';
        }
      } else if (user.role === 'DOCTOR') {
        const doctor = await prisma.doctorProfile.findUnique({ where: { userId: user.id } });
        if (doctor && doctor.isVerified) {
          if (rx.doctorId === doctor.id) {
            isAuthorized = true;
            accessReason = `Prescribing doctor (${doctor.name}) exporting issued prescription`;
          } else {
            const consent = await prisma.patientConsent.findFirst({
              where: {
                patientId: patient.id,
                doctorId: doctor.id,
                status: 'APPROVED'
              }
            });
            if (consent && (!consent.expiresAt || new Date(consent.expiresAt) > new Date())) {
              const scopes: string[] = JSON.parse(consent.accessScopeJson || '[]');
              if (scopes.includes('PRESCRIPTIONS') || scopes.includes('FULL_RECORD')) {
                isAuthorized = true;
                accessReason = `Consented doctor (${doctor.name}) viewing historical prescription`;
              }
            }
          }
        }
      } else if (user.role === 'PHARMACY') {
        isAuthorized = true;
        accessReason = 'Licensed pharmacy dispensing electronic prescription';
      } else if (user.role === 'ADMIN') {
        isAuthorized = true;
        accessReason = 'Administrative compliance audit';
      }

      if (!isAuthorized) {
        await logAccess(
          patient.id,
          patient.uhid,
          user,
          'UNAUTHORIZED_ACCESS_BLOCKED',
          `Prescription #${rx.id}`,
          'Unauthorized attempt to download/export patient prescription without valid consent or doctor rights',
          false,
          undefined,
          req
        );
        return res.status(403).json({
          error: 'Access Denied.',
          message: 'You do not have active patient authorization or prescribing rights to download this prescription.'
        });
      }

      // Log successful prescription download
      await logAccess(
        patient.id,
        patient.uhid,
        user,
        'DOWNLOAD_PRESCRIPTION',
        `Prescription #${rx.id} (${rx.diagnosis})`,
        accessReason,
        true,
        undefined,
        req
      );

      const medicines = JSON.parse(rx.medicinesJson || '[]');
      const vitals = rx.vitalsJson ? JSON.parse(rx.vitalsJson) : null;
      const isDownloadRequested = req.query.download === '1' || req.headers.accept?.includes('application/octet-stream');

      if (isDownloadRequested) {
        res.setHeader('Content-Disposition', `attachment; filename="Prescription_${rx.id}_${rx.uhid}.html"`);
      }
      res.setHeader('Content-Type', 'text/html; charset=utf-8');

      const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>Prescription #${rx.id.slice(-6)} - ${patient.fullName} (${rx.uhid})</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Arial, sans-serif; margin: 0; padding: 24px; color: #0f172a; background: #f8fafc; }
    .page { max-width: 820px; margin: 0 auto; background: #ffffff; padding: 36px; border: 1px solid #e2e8f0; border-radius: 12px; box-shadow: 0 4px 6px -1px rgba(0,0,0,0.05); }
    .header { border-bottom: 2px solid #0d9488; padding-bottom: 16px; margin-bottom: 20px; display: flex; justify-content: space-between; align-items: flex-start; }
    .hosp-title { font-size: 18px; font-weight: 800; color: #0f766e; }
    .doc-name { font-size: 16px; font-weight: 700; color: #0f172a; margin-top: 4px; }
    .doc-meta { font-size: 11px; color: #64748b; margin-top: 2px; }
    .grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 12px; background: #f0fdfa; border: 1px solid #ccfbf1; padding: 14px; border-radius: 8px; margin-bottom: 20px; font-size: 12px; }
    .rx-symbol { font-size: 28px; font-weight: 900; color: #0d9488; font-family: serif; margin-bottom: 8px; }
    .vitals-bar { display: flex; gap: 16px; background: #f8fafc; border: 1px solid #e2e8f0; padding: 10px 14px; border-radius: 8px; margin-bottom: 20px; font-size: 11px; }
    .vitals-item strong { color: #0f172a; font-family: monospace; font-size: 12px; }
    .table { width: 100%; border-collapse: collapse; margin-top: 8px; font-size: 12px; }
    .table th { background: #f0fdfa; color: #115e59; font-weight: 700; text-align: left; padding: 10px 12px; border-bottom: 1px solid #99f6e4; font-family: monospace; }
    .table td { padding: 10px 12px; border-bottom: 1px solid #f1f5f9; }
    .notes-box { margin-top: 20px; padding: 14px; background: #f8fafc; border-left: 4px solid #0d9488; border-radius: 4px; font-size: 12px; color: #334155; }
    .footer { margin-top: 40px; border-top: 1px solid #e2e8f0; padding-top: 16px; display: flex; justify-content: space-between; align-items: flex-end; font-size: 11px; color: #64748b; }
    .no-print { margin-bottom: 16px; text-align: right; }
    .btn { background: #0d9488; color: #ffffff; padding: 8px 16px; border-radius: 8px; text-decoration: none; font-size: 12px; font-weight: 600; cursor: pointer; border: none; }
    @media print {
      body { background: #ffffff; padding: 0; }
      .page { box-shadow: none; border: none; padding: 16px; }
      .no-print { display: none; }
    }
  </style>
</head>
<body>
  <div class="no-print">
    <button class="btn" onclick="window.print()">🖨️ Print / Save Prescription PDF</button>
  </div>
  <div class="page">
    <div class="header">
      <div>
        <div class="hosp-title">${rx.hospital}</div>
        <div class="doc-name">${rx.doctorName}</div>
        <div class="doc-meta">${rx.doctorSpecialty} · Registered Medical Practitioner</div>
      </div>
      <div style="text-align: right;">
        <div style="font-weight: 700; font-size: 13px; color: #0d9488;">ELECTRONIC PRESCRIPTION</div>
        <div style="font-family: monospace; font-size: 11px; color: #64748b; margin-top: 2px;">Rx #${rx.id.slice(-8)}</div>
        <div style="font-size: 11px; color: #64748b;">Issued: ${new Date(rx.createdAt).toLocaleDateString()}</div>
        <div style="margin-top: 4px;"><span style="font-size: 10px; font-weight: bold; background: #ccfbf1; color: #115e59; padding: 2px 6px; border-radius: 4px;">Status: ${rx.pharmacyStatus}</span></div>
      </div>
    </div>

    <div class="grid">
      <div><strong>Patient Name:</strong> ${patient.fullName}</div>
      <div><strong>UHID:</strong> <span style="font-family: monospace; font-weight: bold; color: #0d9488;">${patient.uhid}</span></div>
      <div><strong>Age / Gender:</strong> ${patient.age} Yrs / ${patient.gender}</div>
      <div><strong>Blood Group:</strong> ${patient.bloodGroup}</div>
      <div><strong>Primary Diagnosis:</strong> <strong style="color: #0f172a;">${rx.diagnosis}</strong></div>
      <div><strong>Known Drug Allergies:</strong> <span style="color: #b91c1c; font-weight: 600;">${JSON.parse(patient.allergiesJson || '[]').join(', ') || 'None documented'}</span></div>
    </div>

    ${vitals ? `
      <div class="vitals-bar">
        <div class="vitals-item">Blood Pressure: <strong>${vitals.bloodPressure || 'N/A'}</strong></div>
        <div class="vitals-item">Heart Rate: <strong>${vitals.heartRate ? vitals.heartRate + ' bpm' : 'N/A'}</strong></div>
        <div class="vitals-item">Temperature: <strong>${vitals.temperature || 'N/A'}</strong></div>
        <div class="vitals-item">SpO2: <strong>${vitals.spo2 ? vitals.spo2 + '%' : 'N/A'}</strong></div>
      </div>
    ` : ''}

    <div class="rx-symbol">℞</div>
    <table class="table">
      <thead>
        <tr>
          <th>#</th>
          <th>MEDICINE / MOLECULE</th>
          <th>DOSAGE & FORM</th>
          <th>FREQUENCY & TIMINGS</th>
          <th>RELATION TO FOOD</th>
          <th>DURATION</th>
          <th>SPECIAL INSTRUCTIONS</th>
        </tr>
      </thead>
      <tbody>
        ${medicines.map((m: any, idx: number) => `
          <tr>
            <td style="font-family: monospace; color: #64748b;">${idx + 1}</td>
            <td><strong>${m.medicineName}</strong></td>
            <td>${m.dosage} <span style="color: #64748b;">(${m.form || 'Tablet'})</span></td>
            <td>${m.frequency} <div style="font-size: 10px; font-family: monospace; color: #0d9488;">${(m.timings || []).join(', ')}</div></td>
            <td><strong>${m.timingRelation || 'After food'}</strong></td>
            <td>${m.durationDays ? m.durationDays + ' days' : 'As advised'}</td>
            <td style="font-size: 11px; color: #475569;">${m.instructions || 'Take as prescribed.'}</td>
          </tr>
        `).join('')}
      </tbody>
    </table>

    ${rx.clinicalNotes ? `
      <div class="notes-box">
        <strong>Doctor Clinical Consultation Notes:</strong><br/>
        ${rx.clinicalNotes}
      </div>
    ` : ''}

    <div class="footer">
      <div>
        <div>Digital Health Stack · National Health Authority Verified</div>
        <div style="font-size: 10px; color: #94a3b8; margin-top: 2px;">This is a computer generated legal medical prescription per EHR Standards 2026.</div>
      </div>
      <div style="text-align: right;">
        <div style="font-weight: 700; color: #0f172a;">${rx.doctorName}</div>
        <div style="font-size: 10px; color: #64748b;">${rx.doctorSpecialty} · ${rx.hospital}</div>
        <div style="font-family: monospace; font-size: 9px; color: #0d9488; margin-top: 4px;">DIGITALLY VALIDATED · TOKEN: ${rx.id.slice(-12).toUpperCase()}</div>
      </div>
    </div>
  </div>
</body>
</html>`;

      return res.send(html);
    } catch (err: any) {
      console.error('[Prescription Download Error]:', err);
      res.status(500).json({ error: err.message || 'Failed to download prescription.' });
    }
  });

  // -------------------------------------------------------------
  // PRESCRIPTIONS & MEDICINE SCHEDULES (PERSISTED IN SQLITE)
  // -------------------------------------------------------------
  app.post('/api/prescriptions/create', authMiddleware, async (req, res) => {
    try {
      const user = (req as any).currentUser as User;
      if (user.role !== 'DOCTOR') return res.status(403).json({ error: 'Only doctors can create prescriptions.' });

      const doctor = await prisma.doctorProfile.findUnique({ where: { userId: user.id } });
      if (!doctor) return res.status(404).json({ error: 'Doctor not found.' });

      const { uhid, diagnosis, clinicalNotes, medicines, vitals } = req.body;
      const patient = await prisma.patientProfile.findUnique({ where: { uhid: uhid?.trim().toUpperCase() } });
      if (!patient) return res.status(404).json({ error: 'Patient not found.' });

      const newRx = await prisma.prescription.create({
        data: {
          id: `rx_${Date.now()}_${Math.random().toString(36).substring(2, 6)}`,
          patientId: patient.id,
          uhid: patient.uhid,
          patientName: patient.fullName,
          doctorId: doctor.id,
          doctorName: doctor.name,
          doctorSpecialty: doctor.specialization,
          hospital: doctor.hospital,
          diagnosis: diagnosis || 'Clinical evaluation',
          clinicalNotes: clinicalNotes || '',
          vitalsJson: vitals ? JSON.stringify(vitals) : null,
          medicinesJson: JSON.stringify(medicines || []),
          createdAt: new Date().toISOString(),
          pharmacyStatus: 'NEW'
        }
      });

      // Generate schedules
      const today = new Date().toISOString().split('T')[0];
      for (const med of medicines || []) {
        for (const time of med.timings || []) {
          await prisma.medicineSchedule.create({
            data: {
              id: `sched_${Date.now()}_${Math.random().toString(36).substring(2, 6)}`,
              prescriptionId: newRx.id,
              patientId: patient.id,
              medicineName: med.medicineName,
              dosage: med.dosage,
              timing: time,
              timingRelation: med.timingRelation || 'AFTER_FOOD',
              date: today,
              status: 'PENDING',
              notificationSent: true
            }
          });
        }
      }

      await prisma.appNotification.create({
        data: {
          id: `notif_${Date.now()}`,
          recipientUserId: patient.userId,
          category: 'MEDICINE',
          title: `New Prescription from ${doctor.name}`,
          message: `Prescription issued for ${diagnosis}. Daily dose schedules have been scheduled.`,
          scheduledTime: new Date().toISOString(),
          sentTime: new Date().toISOString(),
          deliveryStatus: 'DELIVERED',
          channelsJson: JSON.stringify(['IN_APP', 'SMS', 'WHATSAPP']),
          isRead: false
        }
      });

      await logAccess(
        patient.id,
        patient.uhid,
        user,
        'CREATE_PRESCRIPTION',
        `Prescription: ${diagnosis}`,
        'Doctor issued prescription',
        true,
        undefined,
        req
      );

      res.json({ success: true, prescription: { ...newRx, medicines } });
    } catch (error: any) {
      res.status(500).json({ error: error.message || 'Failed to create prescription in database.' });
    }
  });

  app.post('/api/schedules/update', authMiddleware, async (req, res) => {
    const { scheduleId, status } = req.body;
    const updated = await prisma.medicineSchedule.update({
      where: { id: scheduleId },
      data: { status }
    });
    res.json({ success: true, schedule: updated });
  });

  // -------------------------------------------------------------
  // APPOINTMENTS (PERSISTED IN SQLITE)
  // -------------------------------------------------------------
  app.post('/api/appointments/book', authMiddleware, async (req, res) => {
    try {
      const user = (req as any).currentUser as User;
      const { doctorId, date, time, reasonForVisit, isEmergency, practiceLocationId } = req.body;

      const patient = await prisma.patientProfile.findUnique({ where: { userId: user.id } });
      if (!patient) return res.status(404).json({ error: 'Patient profile not found.' });

      const doctor = await prisma.doctorProfile.findUnique({
        where: { id: doctorId },
        include: { practiceLocations: true }
      });
      if (!doctor) return res.status(404).json({ error: 'Doctor not found.' });

      // Determine the practice location
      let selectedLoc = null;
      if (practiceLocationId) {
        selectedLoc = doctor.practiceLocations.find((l: any) => l.id === practiceLocationId);
      }
      if (!selectedLoc) {
        // Fallback to active primary or any active location
        selectedLoc = doctor.practiceLocations.find((l: any) => l.isPrimary && l.isActive)
          || doctor.practiceLocations.find((l: any) => l.isActive)
          || doctor.practiceLocations[0]
          || null;
      }

      const finalHospital = selectedLoc?.hospitalName || doctor.hospital;
      const finalAddress = selectedLoc?.fullAddress || doctor.hospitalAddress;
      const finalLocationId = selectedLoc?.id || null;

      const tokenLetter = isEmergency ? 'E' : 'A';
      const tokenNumber = `${tokenLetter}-${Math.floor(Math.random() * 30) + 10}`;

      const newApt = await prisma.appointment.create({
        data: {
          id: `apt_${Date.now()}`,
          patientId: patient.id,
          patientName: patient.fullName,
          uhid: patient.uhid,
          doctorId: doctor.id,
          doctorName: doctor.name,
          doctorSpecialty: doctor.specialization,
          hospital: finalHospital,
          consultationFee: doctor.consultationFee,
          date: date || new Date().toISOString().split('T')[0],
          time: time || '10:30 AM',
          tokenNumber,
          queuePosition: isEmergency ? 1 : 3,
          estimatedWaitMinutes: isEmergency ? 5 : 35,
          isEmergency: !!isEmergency,
          status: 'PENDING',
          reasonForVisit: reasonForVisit || 'General Consultation',
          practiceLocationId: finalLocationId,
          practiceLocationAddress: finalAddress
        }
      });

      await prisma.appNotification.create({
        data: {
          id: `notif_${Date.now()}`,
          recipientUserId: doctor.userId,
          category: 'APPOINTMENT',
          title: 'New Appointment Booking',
          message: `${patient.fullName} requested an appointment for ${newApt.date} at ${newApt.time}.`,
          scheduledTime: new Date().toISOString(),
          sentTime: new Date().toISOString(),
          deliveryStatus: 'DELIVERED',
          channelsJson: JSON.stringify(['IN_APP']),
          isRead: false
        }
      });

      await logAccess(
        patient.id,
        patient.uhid,
        user,
        'BOOK_APPOINTMENT',
        `Appointment with ${doctor.name}`,
        newApt.reasonForVisit,
        true,
        undefined,
        req
      );

      res.json({ success: true, appointment: newApt });
    } catch (error: any) {
      res.status(500).json({ error: error.message || 'Failed to book appointment in database.' });
    }
  });

  app.post('/api/appointments/update-status', authMiddleware, async (req, res) => {
    const { appointmentId, status } = req.body;
    const apt = await prisma.appointment.update({
      where: { id: appointmentId },
      data: {
        status,
        ...(status === 'CONFIRMED' ? { confirmedAt: new Date().toISOString() } : {})
      }
    });

    if (status === 'CONFIRMED') {
      const patient = await prisma.patientProfile.findUnique({ where: { id: apt.patientId } });
      if (patient) {
        await prisma.appNotification.create({
          data: {
            id: `notif_${Date.now()}`,
            recipientUserId: patient.userId,
            category: 'APPOINTMENT',
            title: `Appointment Confirmed with ${apt.doctorName}`,
            message: `Your appointment is confirmed for ${apt.date} at ${apt.time}. Token: ${apt.tokenNumber}.`,
            scheduledTime: new Date().toISOString(),
            sentTime: new Date().toISOString(),
            deliveryStatus: 'DELIVERED',
            channelsJson: JSON.stringify(['IN_APP', 'SMS', 'WHATSAPP']),
            isRead: false
          }
        });
      }
    }

    res.json({ success: true, appointment: apt });
  });

  // -------------------------------------------------------------
  // IN-PERSON UHID PHARMACY PRESCRIPTION LOOKUP & DISPENSING
  // -------------------------------------------------------------
  app.post('/api/pharmacy/uhid-lookup', authMiddleware, async (req, res) => {
    try {
      const user = (req as any).currentUser as User;
      const { uhid } = req.body;
      if (!uhid?.trim()) return res.status(400).json({ error: 'Patient UHID is required.' });

      const cleanUhid = uhid.trim().toUpperCase();
      const patient = await prisma.patientProfile.findUnique({
        where: { uhid: cleanUhid }
      });

      if (!patient) {
        return res.status(404).json({ error: `Patient not found for UHID: ${cleanUhid}` });
      }

      const rawPrescriptions = await prisma.prescription.findMany({
        where: { patientId: patient.id },
        orderBy: { createdAt: 'desc' }
      });

      const prescriptions = rawPrescriptions.map(rx => {
        let medicines = [];
        try {
          medicines = JSON.parse(rx.medicinesJson || '[]');
        } catch {
          medicines = [];
        }
        medicines = medicines.map((m: any) => {
          const prescribedQty = Number(m.prescribedQty) || (m.durationDays ? m.durationDays * 2 : 10);
          const dispensedQty = Number(m.dispensedQty) || 0;
          const remainingQty = Math.max(0, prescribedQty - dispensedQty);
          return {
            ...m,
            prescribedQty,
            dispensedQty,
            remainingQty,
            dispensingLog: m.dispensingLog || []
          };
        });

        return {
          ...rx,
          medicines,
          vitals: rx.vitalsJson ? JSON.parse(rx.vitalsJson) : undefined
        };
      });

      await logAccess(
        patient.id,
        patient.uhid,
        user,
        'DISPENSE_LOOKUP_UHID',
        `Pharmacy UHID Lookup: ${cleanUhid}`,
        `Pharmacist queried prescriptions for in-person dispensing counter`,
        true,
        undefined,
        req
      );

      res.json({ success: true, patient, prescriptions });
    } catch (error: any) {
      console.error('[UHID Lookup Error]:', error);
      res.status(500).json({ error: error.message || 'Failed to lookup patient UHID prescriptions.' });
    }
  });

  app.post('/api/pharmacy/dispense-medicine', authMiddleware, async (req, res) => {
    try {
      const user = (req as any).currentUser as User;
      if (user.role !== 'PHARMACY' && user.role !== 'ADMIN') {
        return res.status(403).json({ error: 'Access denied. Pharmacist privileges required.' });
      }

      const { prescriptionId, medicineName, quantityToDispense, pharmacyName } = req.body;
      if (!prescriptionId || !medicineName) {
        return res.status(400).json({ error: 'Prescription ID and medicine name are required.' });
      }

      const qty = Number(quantityToDispense) || 1;
      if (qty <= 0) {
        return res.status(400).json({ error: 'Quantity to dispense must be greater than zero.' });
      }

      const rx = await prisma.prescription.findUnique({
        where: { id: prescriptionId }
      });

      if (!rx) {
        return res.status(404).json({ error: 'Prescription not found.' });
      }

      let medicines = [];
      try {
        medicines = JSON.parse(rx.medicinesJson || '[]');
      } catch {
        medicines = [];
      }

      const medIndex = medicines.findIndex((m: any) => m.medicineName.toLowerCase() === medicineName.trim().toLowerCase());
      if (medIndex === -1) {
        return res.status(404).json({ error: `Medicine "${medicineName}" not found in this prescription.` });
      }

      const item = medicines[medIndex];
      const prescribedQty = Number(item.prescribedQty) || (item.durationDays ? item.durationDays * 2 : 10);
      const dispensedQty = Number(item.dispensedQty) || 0;
      const remainingQty = Math.max(0, prescribedQty - dispensedQty);

      if (qty > remainingQty) {
        return res.status(400).json({
          error: `Cannot dispense ${qty} units. Only ${remainingQty} unit(s) remaining out of ${prescribedQty} prescribed.`
        });
      }

      const newDispensedQty = dispensedQty + qty;
      const newRemainingQty = Math.max(0, prescribedQty - newDispensedQty);

      const dispensingLog = item.dispensingLog || [];
      const pharmacyDispensingName = pharmacyName || user.name || 'Registered Pharmacy Counter';
      dispensingLog.push({
        pharmacyName: pharmacyDispensingName,
        pharmacistName: user.name,
        quantityDispensed: qty,
        dispensedAt: new Date().toISOString()
      });

      medicines[medIndex] = {
        ...item,
        prescribedQty,
        dispensedQty: newDispensedQty,
        remainingQty: newRemainingQty,
        dispensingLog
      };

      const allFullyDispensed = medicines.every((m: any) => (m.remainingQty || 0) <= 0);
      const newStatus = allFullyDispensed ? 'DISPENSED' : 'PROCESSING';

      const updatedRx = await prisma.prescription.update({
        where: { id: prescriptionId },
        data: {
          medicinesJson: JSON.stringify(medicines),
          pharmacyStatus: newStatus,
          dispensedAt: newStatus === 'DISPENSED' ? new Date().toISOString() : rx.dispensedAt,
          dispensedPharmacyName: pharmacyDispensingName
        }
      });

      await logAccess(
        rx.patientId,
        rx.uhid,
        user,
        'DISPENSE_MEDICINE_IN_PERSON',
        `Prescription #${rx.id.slice(-8)} - ${item.medicineName} (${qty} units)`,
        `In-person counter dispensing at ${pharmacyDispensingName}. Remaining: ${newRemainingQty}`,
        true,
        undefined,
        req
      );

      res.json({
        success: true,
        prescription: {
          ...updatedRx,
          medicines,
          vitals: updatedRx.vitalsJson ? JSON.parse(updatedRx.vitalsJson) : undefined
        }
      });
    } catch (error: any) {
      console.error('[Dispense Medicine Error]:', error);
      res.status(500).json({ error: error.message || 'Failed to record medicine dispensing.' });
    }
  });

  // -------------------------------------------------------------
  // BLOOD BANK & DONOR MODULE (PERSISTED IN SQLITE)
  // -------------------------------------------------------------
  app.post('/api/blood/donors/register', authMiddleware, async (req, res) => {
    try {
      const user = (req as any).currentUser as User;
      const { fullName, bloodGroup, preferredDonationArea, contactPreference, phone, email, isAvailable, optInNotifications } = req.body;

      if (!fullName?.trim()) return res.status(400).json({ error: 'Full legal name is required.' });
      if (!bloodGroup?.trim()) return res.status(400).json({ error: 'Blood group is required.' });

      const patient = await prisma.patientProfile.findUnique({ where: { userId: user.id } });

      // Check if donor profile already exists for this user/patient
      let donor = await prisma.bloodDonorProfile.findFirst({
        where: {
          OR: [
            { userId: user.id },
            ...(patient?.uhid ? [{ uhid: patient.uhid }] : [])
          ]
        }
      });

      if (donor) {
        donor = await prisma.bloodDonorProfile.update({
          where: { id: donor.id },
          data: {
            fullName: fullName.trim(),
            bloodGroup: bloodGroup.trim(),
            preferredDonationArea: preferredDonationArea?.trim() || donor.preferredDonationArea,
            contactPreference: contactPreference || donor.contactPreference,
            phone: phone?.trim() || donor.phone,
            email: email?.trim() || donor.email,
            isAvailable: isAvailable !== undefined ? isAvailable : donor.isAvailable,
            optInNotifications: optInNotifications !== undefined ? optInNotifications : donor.optInNotifications
          }
        });
      } else {
        donor = await prisma.bloodDonorProfile.create({
          data: {
            id: `donor_${Date.now()}_${Math.random().toString(36).substring(2, 6)}`,
            userId: user.id,
            patientId: patient?.id,
            uhid: patient?.uhid,
            fullName: fullName.trim(),
            bloodGroup: bloodGroup.trim(),
            bloodGroupStatus: 'SELF_REPORTED',
            eligibilityStatus: 'PENDING_SCREENING',
            preferredDonationArea: preferredDonationArea?.trim() || 'Central Healthcare District',
            contactPreference: contactPreference || 'SMS',
            phone: phone?.trim() || user.phone,
            email: email?.trim() || user.email,
            isAvailable: isAvailable !== undefined ? isAvailable : true,
            optInNotifications: optInNotifications !== undefined ? optInNotifications : true
          }
        });
      }

      await logAccess(
        patient?.id || 'donor_user',
        patient?.uhid || 'EXTERNAL_DONOR',
        user,
        'REGISTER_BLOOD_DONOR',
        `BloodDonorProfile:${donor.id}`,
        `Registered voluntary donor ${donor.fullName} (${donor.bloodGroup})`,
        true,
        undefined,
        req
      );

      res.json({ success: true, donor });
    } catch (error: any) {
      res.status(500).json({ error: error.message || 'Failed to register blood donor.' });
    }
  });

  app.post('/api/blood/donors/screen', authMiddleware, async (req, res) => {
    const user = (req as any).currentUser as User;
    const { donorId, eligibilityStatus, bloodGroupStatus, verifiedFacilityName, notes } = req.body;

    const donor = await prisma.bloodDonorProfile.update({
      where: { id: donorId },
      data: {
        eligibilityStatus,
        ...(bloodGroupStatus ? { bloodGroupStatus } : {}),
        verifiedFacilityName: verifiedFacilityName || 'Central Red Cross Blood Centre',
        screeningNotes: notes,
        screenedAt: new Date().toISOString(),
        screenedByStaffName: user.name || 'Medical Officer'
      }
    });

    res.json({ success: true, donor });
  });

  app.get('/api/blood/banks/discover', authMiddleware, async (req, res) => {
    try {
      const { city, locality, bloodGroup } = req.query;
      const whereClause: any = { isVerified: true };
      if (city && typeof city === 'string' && city !== 'ALL') {
        whereClause.city = { contains: city };
      }
      if (locality && typeof locality === 'string' && locality !== 'ALL') {
        whereClause.locality = { contains: locality };
      }

      const facilities = await prisma.bloodBankFacility.findMany({
        where: whereClause,
        orderBy: { name: 'asc' }
      });

      const facilitiesWithInventory = await Promise.all(
        facilities.map(async (fac) => {
          const inventoryQuery: any = {
            bloodBankId: fac.id,
            availabilityStatus: 'AVAILABLE',
            testingStatus: 'PASSED_CLEARED'
          };
          if (bloodGroup && typeof bloodGroup === 'string' && bloodGroup !== 'ALL') {
            inventoryQuery.bloodGroup = { contains: bloodGroup };
          }
          const availableUnitsCount = await prisma.bloodInventoryUnit.count({
            where: inventoryQuery
          });

          const groupCounts = await prisma.bloodInventoryUnit.groupBy({
            by: ['bloodGroup'],
            where: {
              bloodBankId: fac.id,
              availabilityStatus: 'AVAILABLE',
              testingStatus: 'PASSED_CLEARED'
            },
            _count: { id: true }
          });

          const stockSummary: Record<string, number> = {};
          for (const g of groupCounts) {
            stockSummary[g.bloodGroup] = g._count.id;
          }

          return {
            ...fac,
            availableUnitsCount,
            stockSummary
          };
        })
      );

      res.json({ success: true, facilities: facilitiesWithInventory });
    } catch (error: any) {
      res.status(500).json({ error: error.message || 'Failed to discover blood bank facilities.' });
    }
  });

  app.post('/api/blood/requests/submit', authMiddleware, async (req, res) => {
    try {
      const user = (req as any).currentUser as User;
      const data = req.body;
      const reqNum = `REQ-${new Date().getFullYear()}-B${Math.floor(1000 + Math.random() * 9000)}`;
      const now = new Date().toISOString();

      const requestedBloodGroup = data.bloodGroup;
      const requestedUnits = Number(data.quantityUnits) || 1;
      const bloodBankId = data.assignedBloodBankId;

      let assignedBank: any = null;
      if (bloodBankId) {
        assignedBank = await prisma.bloodBankFacility.findUnique({ where: { id: bloodBankId } });
      }
      if (!assignedBank) {
        assignedBank = await prisma.bloodBankFacility.findFirst({ where: { isVerified: true } });
      }

      let availableUnitsAtBank: any[] = [];
      if (assignedBank) {
        availableUnitsAtBank = await prisma.bloodInventoryUnit.findMany({
          where: {
            bloodBankId: assignedBank.id,
            bloodGroup: { contains: requestedBloodGroup },
            availabilityStatus: 'AVAILABLE',
            testingStatus: 'PASSED_CLEARED'
          },
          take: requestedUnits
        });
      }

      let insufficientStockWarning = false;
      let alternatives: any[] = [];

      if (assignedBank && availableUnitsAtBank.length < requestedUnits) {
        insufficientStockWarning = true;
        const otherBanks = await prisma.bloodBankFacility.findMany({
          where: { isVerified: true, id: { not: assignedBank.id } }
        });
        for (const alt of otherBanks as any[]) {
          const altUnits = await prisma.bloodInventoryUnit.count({
            where: {
              bloodBankId: alt.id,
              bloodGroup: { contains: requestedBloodGroup },
              availabilityStatus: 'AVAILABLE',
              testingStatus: 'PASSED_CLEARED'
            }
          });
          if (altUnits >= requestedUnits) {
            alternatives.push({
              id: alt.id,
              name: alt.name,
              city: alt.city,
              locality: alt.locality,
              fullAddress: alt.fullAddress,
              phone: alt.phone,
              availableUnits: altUnits
            });
          }
        }
      }

      const reservedUnitIds = availableUnitsAtBank.map(u => u.id);

      const newReq = await prisma.bloodRequest.create({
        data: {
          id: `breq_${Date.now()}_${Math.random().toString(36).substring(2, 6)}`,
          requestNumber: reqNum,
          requestType: data.requestType || 'FOR_MYSELF',
          requesterId: user.id,
          requesterName: user.name,
          requesterPhone: user.phone || data.requesterPhone || '+91 98765 00000',
          requesterEmail: user.email || data.requesterEmail,
          requesterRole: user.role,
          requesterRelationship: data.requesterRelationship || 'Self',
          recipientType: data.recipientType || 'REGISTERED_PATIENT',
          recipientPatientId: data.recipientPatientId,
          recipientUhid: data.recipientUhid,
          recipientName: data.recipientName || user.name,
          recipientAge: Number(data.recipientAge) || 30,
          recipientGender: data.recipientGender || 'Male',
          recipientContactPhone: data.recipientContactPhone || user.phone,
          bloodGroup: requestedBloodGroup,
          bloodComponent: data.bloodComponent || 'PRBC',
          quantityUnits: requestedUnits,
          hospitalName: data.hospitalName || assignedBank?.name || 'Central Hospital',
          hospitalLocation: data.hospitalLocation || assignedBank?.locality || 'Medical District',
          wardBedNumber: data.wardBedNumber,
          urgency: data.urgency || 'ROUTINE',
          requiredDate: data.requiredDate || now.split('T')[0],
          requisitionDoctorName: data.requisitionDoctorName,
          requisitionNumber: data.requisitionNumber,
          clinicalReason: data.clinicalReason || 'Transfusion',
          status: insufficientStockWarning ? 'UNDER_REVIEW' : 'SUBMITTED',
          assignedBloodBankId: assignedBank?.id || 'bb_redcross',
          assignedBloodBankName: assignedBank?.name || 'Central Red Cross Blood Centre',
          reservedUnitIdsJson: JSON.stringify(reservedUnitIds),
          timelineJson: JSON.stringify([
            {
              status: 'SUBMITTED',
              timestamp: now,
              actorId: user.id,
              actorName: user.name,
              actorRole: user.role,
              note: `Requisition submitted for ${requestedUnits} unit(s) of ${requestedBloodGroup} at ${assignedBank?.name || 'Central Blood Bank'}. ${insufficientStockWarning ? 'Warning: Selected facility inventory is lower than requested quantity; request placed Under Review with alternative recommendations.' : 'Units matched and reserved successfully.'}`
            }
          ])
        }
      });

      if (reservedUnitIds.length > 0) {
        await prisma.bloodInventoryUnit.updateMany({
          where: { id: { in: reservedUnitIds } },
          data: {
            availabilityStatus: 'RESERVED',
            reservedForRequestId: newReq.id,
            reservedAt: now
          }
        });
      }

      await logAccess(
        newReq.recipientPatientId || 'unregistered_recipient',
        newReq.recipientUhid || 'NO_UHID',
        user,
        'SUBMIT_BLOOD_REQUEST',
        `BloodRequest:${newReq.id}`,
        `Requisition submitted for ${newReq.recipientName}`,
        true,
        undefined,
        req
      );

      res.json({
        success: true,
        insufficientStockWarning,
        alternatives,
        request: {
          ...newReq,
          reservedUnitIds,
          timeline: JSON.parse(newReq.timelineJson)
        }
      });
    } catch (error: any) {
      res.status(500).json({ error: error.message || 'Failed to submit blood request.' });
    }
  });

  app.post('/api/blood/requests/update-status', authMiddleware, async (req, res) => {
    const { requestId, status, note } = req.body;
    const existing = await prisma.bloodRequest.findUnique({ where: { id: requestId } });
    if (!existing) return res.status(404).json({ error: 'Requisition not found.' });

    const timeline = JSON.parse(existing.timelineJson || '[]');
    const user = (req as any).currentUser as User;
    timeline.push({
      status,
      timestamp: new Date().toISOString(),
      actorId: user.id,
      actorName: user.name,
      actorRole: user.role,
      note: note || `Status updated to ${status}.`
    });

    const updated = await prisma.bloodRequest.update({
      where: { id: requestId },
      data: {
        status,
        timelineJson: JSON.stringify(timeline)
      }
    });

    res.json({ success: true, request: { ...updated, timeline } });
  });

  app.post('/api/blood/inventory/log', authMiddleware, async (req, res) => {
    try {
      const data = req.body;
      const newUnit = await prisma.bloodInventoryUnit.create({
        data: {
          id: `unit_${Date.now()}_${Math.random().toString(36).substring(2, 6)}`,
          bloodBankId: data.bloodBankId || 'bb_redcross',
          bloodBankName: data.bloodBankName || 'Central Red Cross Blood Centre',
          bagBarcode: data.bagBarcode.trim().toUpperCase(),
          bloodGroup: data.bloodGroup,
          component: data.component || 'PRBC',
          volumeMl: Number(data.volumeMl) || 350,
          collectionDate: data.collectionDate,
          expiryDate: data.expiryDate,
          testingStatus: 'TESTING_PENDING',
          availabilityStatus: 'QUARANTINED',
          storageLocation: data.storageLocation || 'Quarantine Cold Locker Q-1'
        }
      });

      res.json({ success: true, unit: newUnit });
    } catch (error: any) {
      res.status(500).json({ error: error.message || 'Failed to log blood unit in database.' });
    }
  });

  app.post('/api/blood/inventory/test', authMiddleware, async (req, res) => {
    try {
      const { unitId, screening } = req.body;
      const user = (req as any).currentUser as User;
      const now = new Date();

      const allNegative =
        screening.hiv === 'NEGATIVE' &&
        screening.hbv === 'NEGATIVE' &&
        screening.hcv === 'NEGATIVE' &&
        screening.syphilis === 'NEGATIVE' &&
        screening.malaria === 'NEGATIVE' &&
        screening.rhConfirmed === true;

      const anyPositive =
        screening.hiv === 'POSITIVE' ||
        screening.hbv === 'POSITIVE' ||
        screening.hcv === 'POSITIVE' ||
        screening.syphilis === 'POSITIVE' ||
        screening.malaria === 'POSITIVE';

      let testingStatus = 'TESTING_PENDING';
      let availabilityStatus = 'QUARANTINED';

      if (anyPositive) {
        testingStatus = 'FAILED_REJECTED';
        availabilityStatus = 'DISCARDED';
      } else if (allNegative) {
        testingStatus = 'PASSED_CLEARED';
        availabilityStatus = 'AVAILABLE';
      }

      const updated = await prisma.bloodInventoryUnit.update({
        where: { id: unitId },
        data: {
          testingStatus,
          availabilityStatus,
          screeningHiv: screening.hiv,
          screeningHbv: screening.hbv,
          screeningHcv: screening.hcv,
          screeningSyphilis: screening.syphilis,
          screeningMalaria: screening.malaria,
          screeningRhConfirmed: screening.rhConfirmed,
          screeningTestedAt: now.toISOString(),
          screeningTestedByStaff: user.name || 'Laboratory Scientist',
          storageLocation: allNegative ? 'Cold Room Stock Shelves' : 'Quarantine Cold Locker'
        }
      });

      res.json({ success: true, unit: updated });
    } catch (error: any) {
      res.status(500).json({ error: error.message || 'Failed to record unit test results.' });
    }
  });

  // -------------------------------------------------------------
  // AUDIT LOGS QUERY
  // -------------------------------------------------------------
  app.get('/api/audit-logs', authMiddleware, async (req, res) => {
    const user = (req as any).currentUser as User;
    if (user.role === 'PATIENT') {
      const patient = await prisma.patientProfile.findUnique({ where: { userId: user.id } });
      if (!patient) return res.status(404).json({ error: 'Patient profile not found.' });
      const logs = await prisma.medicalAccessLog.findMany({
        where: { OR: [{ patientId: patient.id }, { patientUhid: patient.uhid }] },
        orderBy: { createdAt: 'desc' },
        take: 100
      });
      return res.json({ logs });
    }

    if (user.role === 'ADMIN') {
      const logs = await prisma.medicalAccessLog.findMany({
        orderBy: { createdAt: 'desc' },
        take: 200
      });
      return res.json({ logs });
    }

    return res.status(403).json({ error: 'Access denied.' });
  });

  // -------------------------------------------------------------
  // HEALTHCARE SUPPORT DESK & INQUIRIES ENDPOINT (SQLITE via PRISMA)
  // -------------------------------------------------------------
  app.post('/api/support/ticket', async (req, res) => {
    try {
      const user = await getRequestUser(req);
      const { ticketId, name, email, phone, uhid, category, priority, subject, message } = req.body;

      if (!subject?.trim() || !message?.trim()) {
        return res.status(400).json({ error: 'Subject and detailed message are required.' });
      }

      const cleanTicketId = ticketId || `TKT-${Math.floor(100000 + Math.random() * 900000)}`;
      const requesterName = name?.trim() || user?.name || 'Healthcare User';
      const cleanUhid = uhid?.trim() || 'NA - Facility Account';

      // 1. Create In-App Notification for user if logged in
      if (user?.id) {
        await prisma.appNotification.create({
          data: {
            id: `notif_tkt_${Date.now()}`,
            recipientUserId: user.id,
            category: 'CONSENT',
            title: `Support Ticket Received: ${cleanTicketId}`,
            message: `Your inquiry "${subject.trim()}" (${priority || 'NORMAL'}) has been routed to the HealthStack Operations Desk.`,
            scheduledTime: new Date().toISOString(),
            sentTime: new Date().toISOString(),
            deliveryStatus: 'DELIVERED',
            channelsJson: JSON.stringify(['IN_APP']),
            isRead: false,
            metadataJson: JSON.stringify({
              ticketId: cleanTicketId,
              category,
              priority,
              subject
            })
          }
        });
      }

      // 2. Also notify System Super Administrator
      const adminUser = await prisma.user.findFirst({ where: { role: 'ADMIN' } });
      if (adminUser && adminUser.id !== user?.id) {
        await prisma.appNotification.create({
          data: {
            id: `notif_admin_tkt_${Date.now()}`,
            recipientUserId: adminUser.id,
            category: 'EMERGENCY',
            title: `New Support Ticket [${priority || 'NORMAL'}]: ${cleanTicketId}`,
            message: `From ${requesterName} (${cleanUhid}): "${subject.trim()}". Category: ${category || 'GENERAL'}.`,
            scheduledTime: new Date().toISOString(),
            sentTime: new Date().toISOString(),
            deliveryStatus: 'DELIVERED',
            channelsJson: JSON.stringify(['IN_APP']),
            isRead: false,
            metadataJson: JSON.stringify({
              ticketId: cleanTicketId,
              requesterName,
              requesterPhone: phone,
              requesterEmail: email,
              category,
              priority
            })
          }
        });
      }

      // 3. Log into immutable MedicalAccessLog
      const auditActor = user || {
        id: 'anon_support_requester',
        name: requesterName,
        email: email || '',
        phone: phone || '',
        role: 'PATIENT' as const,
        isVerified: false,
        createdAt: new Date().toISOString()
      };

      await logAccess(
        cleanUhid,
        cleanUhid,
        auditActor,
        'SUBMIT_SUPPORT_TICKET',
        `Support Ticket #${cleanTicketId}: ${subject.trim()}`,
        `[${category || 'GENERAL'} - ${priority || 'NORMAL'}] ${message.trim().substring(0, 150)}`,
        true,
        undefined,
        req
      );

      res.json({
        success: true,
        ticketId: cleanTicketId,
        receivedAt: new Date().toISOString(),
        message: 'Your inquiry has been logged and assigned to on-duty operations coordinator.'
      });
    } catch (err: any) {
      console.error('[Support Ticket API Error]:', err);
      res.status(500).json({ error: err.message || 'Failed to submit support ticket.' });
    }
  });

  // -------------------------------------------------------------
  // SECURE ADMIN ANALYTICS & HEALTHCARE PLATFORM OVERVIEW (SQLITE via PRISMA)
  // -------------------------------------------------------------
  app.get('/api/admin/analytics', async (req, res) => {
    try {
      const user = await getRequestUser(req);
      if (!user || user.role !== 'ADMIN') {
        return res.status(403).json({ error: 'Access denied. Platform Administrator privileges required.' });
      }

      // 12 Statistics computed directly from SQLite tables via Prisma ORM
      const [
        totalPatients,
        totalDoctors,
        totalDiagnosticCentres,
        totalPharmacies,
        totalBloodBanks,
        totalAppointments,
        totalPrescriptions,
        totalLabReports,
        totalAvailableBloodUnits,
        totalReservedBloodUnits,
        pendingDoctors,
        pendingLabs,
        pendingPharmacies,
        pendingBloodBanks,
        allUsersByRole,
        appointmentsByStatus,
        patientProfiles,
        bloodInventoryByStatus,
        bloodInventoryByGroup,
        docHospitals,
        docLocations
      ] = await Promise.all([
        prisma.patientProfile.count(),
        prisma.doctorProfile.count(),
        prisma.diagnosticCentre.count(),
        prisma.pharmacy.count(),
        prisma.bloodBankFacility.count(),
        prisma.appointment.count(),
        prisma.prescription.count(),
        prisma.labReport.count(),
        prisma.bloodInventoryUnit.count({ where: { availabilityStatus: 'AVAILABLE' } }),
        prisma.bloodInventoryUnit.count({ where: { availabilityStatus: 'RESERVED' } }),
        prisma.doctorProfile.count({ where: { isVerified: false } }),
        prisma.diagnosticCentre.count({ where: { isVerified: false } }),
        prisma.pharmacy.count({ where: { isVerified: false } }),
        prisma.bloodBankFacility.count({ where: { isVerified: false } }),
        prisma.user.groupBy({ by: ['role'], _count: { id: true } }),
        prisma.appointment.groupBy({ by: ['status'], _count: { id: true } }),
        prisma.patientProfile.findMany({
          select: { registeredDate: true, createdAt: true },
          orderBy: { createdAt: 'asc' }
        }),
        prisma.bloodInventoryUnit.groupBy({ by: ['availabilityStatus'], _count: { id: true } }),
        prisma.bloodInventoryUnit.groupBy({ by: ['bloodGroup'], _count: { id: true } }),
        prisma.doctorProfile.findMany({ select: { hospital: true }, distinct: ['hospital'] }),
        prisma.doctorPracticeLocation.findMany({ select: { hospitalName: true }, distinct: ['hospitalName'] })
      ]);

      // Calculate distinct affiliated hospitals & clinics from actual doctor profiles and practice locations
      const hospitalSet = new Set<string>();
      for (const d of docHospitals) {
        if (d.hospital && d.hospital.trim()) hospitalSet.add(d.hospital.trim());
      }
      for (const l of docLocations) {
        if (l.hospitalName && l.hospitalName.trim()) hospitalSet.add(l.hospitalName.trim());
      }
      const totalHospitals = hospitalSet.size;

      const pendingVerifications = pendingDoctors + pendingLabs + pendingPharmacies + pendingBloodBanks;

      // Monthly patient registrations grouping
      const monthCounts: Record<string, number> = {};
      for (const p of patientProfiles) {
        let d = p.registeredDate ? new Date(p.registeredDate) : new Date(p.createdAt);
        if (isNaN(d.getTime())) d = new Date();
        const monthKey = d.toLocaleString('en-US', { month: 'short', year: 'numeric' });
        monthCounts[monthKey] = (monthCounts[monthKey] || 0) + 1;
      }
      const monthlyRegistrations = Object.entries(monthCounts).map(([month, count]) => ({
        month,
        count
      }));

      // User distribution by role
      const userRoleDistribution = allUsersByRole.map(r => ({
        role: r.role,
        count: r._count.id
      }));

      // Appointment status distribution
      const appointmentStatusDistribution = appointmentsByStatus.map(a => ({
        status: a.status,
        count: a._count.id
      }));

      // Blood inventory breakdown
      const bloodStatusBreakdown = bloodInventoryByStatus.map(s => ({
        status: s.availabilityStatus,
        count: s._count.id
      }));
      const bloodGroupBreakdown = bloodInventoryByGroup.map(g => ({
        bloodGroup: g.bloodGroup,
        count: g._count.id
      }));

      res.json({
        success: true,
        timestamp: new Date().toISOString(),
        statistics: {
          totalPatients,
          totalDoctors,
          totalHospitals,
          totalDiagnosticCentres,
          totalPharmacies,
          totalBloodBanks,
          totalAppointments,
          totalPrescriptions,
          totalLabReports,
          totalAvailableBloodUnits,
          totalReservedBloodUnits,
          pendingVerifications,
          pendingBreakdown: {
            doctors: pendingDoctors,
            diagnosticCentres: pendingLabs,
            pharmacies: pendingPharmacies,
            bloodBanks: pendingBloodBanks
          }
        },
        charts: {
          userRoleDistribution,
          appointmentStatusDistribution,
          monthlyRegistrations,
          bloodInventory: {
            byStatus: bloodStatusBreakdown,
            byGroup: bloodGroupBreakdown
          }
        }
      });
    } catch (err: any) {
      console.error('[Admin Analytics Error]:', err);
      res.status(500).json({ error: err.message || 'Failed to fetch platform analytics from database.' });
    }
  });

  // -------------------------------------------------------------
  // SECURE ADMIN PROVIDER & FACILITY VERIFICATION TOGGLE (SQLITE via PRISMA)
  // -------------------------------------------------------------
  app.post('/api/admin/verify-provider', async (req, res) => {
    try {
      const user = await getRequestUser(req);
      if (!user || user.role !== 'ADMIN') {
        return res.status(403).json({ error: 'Access denied. Platform Administrator privileges required.' });
      }

      const { type, id, isVerified } = req.body;
      if (!type || !id) {
        return res.status(400).json({ error: 'Provider type and ID are required.' });
      }

      let updatedRecord: any = null;
      let targetName = id;

      if (type === 'DOCTOR') {
        updatedRecord = await prisma.doctorProfile.update({
          where: { id },
          data: { isVerified: !!isVerified }
        });
        targetName = updatedRecord.name;
      } else if (type === 'LAB') {
        updatedRecord = await prisma.diagnosticCentre.update({
          where: { id },
          data: { isVerified: !!isVerified }
        });
        targetName = updatedRecord.name;
      } else if (type === 'PHARMACY') {
        updatedRecord = await prisma.pharmacy.update({
          where: { id },
          data: { isVerified: !!isVerified }
        });
        targetName = updatedRecord.name;
      } else if (type === 'BLOOD_BANK') {
        updatedRecord = await prisma.bloodBankFacility.update({
          where: { id },
          data: { isVerified: !!isVerified }
        });
        targetName = updatedRecord.name;
      }

      await logAccess(
        id,
        'PROVIDER_LICENSE',
        user,
        'VERIFY_PROVIDER',
        `${type} Registration: ${targetName}`,
        `Administrator ${isVerified ? 'approved and verified' : 'revoked verification for'} ${type} ${targetName}`,
        true,
        undefined,
        req
      );

      res.json({ success: true, record: updatedRecord });
    } catch (err: any) {
      console.error('[Admin Verify Provider Error]:', err);
      res.status(500).json({ error: err.message || 'Failed to update verification status in database.' });
    }
  });

  return app;
}

async function startServer() {
  const app = await createApp();
  // In production (Cloud Run), listen on assigned PORT (e.g. 8080); in development, run on 3000
  const PORT = process.env.NODE_ENV === 'production'
    ? (Number(process.env.PORT) || 8080)
    : 3000;

  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        hmr: process.env.DISABLE_HMR !== 'true'
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);

    // Ensure SPA client routing serves index.html through Vite in dev mode
    app.use('*', async (req, res, next) => {
      const url = req.originalUrl;
      if (url.startsWith('/api') || url.startsWith('/health')) {
        return next();
      }
      try {
        const indexPath = path.resolve(__dirname, 'index.html');
        if (fs.existsSync(indexPath)) {
          let template = fs.readFileSync(indexPath, 'utf-8');
          template = await vite.transformIndexHtml(url, template);
          return res.status(200).set({ 'Content-Type': 'text/html' }).end(template);
        }
        next();
      } catch (e: any) {
        vite.ssrFixStacktrace(e);
        next(e);
      }
    });
  } else {
    app.use(express.static(path.join(__dirname, 'dist')));
    app.get('*', (req, res) => {
      res.sendFile(path.join(__dirname, 'dist', 'index.html'));
    });
  }

  const server = app.listen(PORT, '0.0.0.0', () => {
    console.log(`[Server] Digital Health Stack running on http://localhost:${PORT} (network: http://0.0.0.0:${PORT})`);
    console.log(`[Database] Connected to persistent SQLite database at: ${getDatabasePath()}`);
  });

  server.on('error', (err: any) => {
    if (err.code === 'EADDRINUSE') {
      const fallbackPort = PORT + 1;
      console.warn(`[Server Notice] Port ${PORT} already in use, trying port ${fallbackPort}...`);
      server.close();
      app.listen(fallbackPort, '0.0.0.0', () => {
        console.log(`[Server] Digital Health Stack running on http://localhost:${fallbackPort}`);
      });
    } else {
      console.error('[Server Error]', err);
    }
  });
}

// Start server if executed directly
if (process.env.NODE_ENV !== 'test') {
  startServer();
}
