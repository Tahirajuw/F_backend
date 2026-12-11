// ============================================================
// FortifyLens MOBILE Backend — Entry Point
// Same Firebase project/database as the web backend. This copy
// simply doesn't expose the analysis-run endpoints (see analysis.js).
// Runs on a different port by default so it can run alongside the
// web backend on the same machine during development.
// ============================================================

const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const morgan = require('morgan');
require('dotenv').config();

const app = express();

// ─── MIDDLEWARE ───────────────────────────────────────────────
app.use(helmet());
// Allowed browser/app origins:
//  - https://localhost / capacitor://localhost  -> the Android app (Capacitor WebView)
//  - http://localhost:8443                      -> local dev server
//  - FRONTEND_URL                               -> one or more extra origins, comma separated
const allowedOrigins = [
  'https://localhost',
  'capacitor://localhost',
  'http://localhost',
  'http://localhost:8443',
  ...(process.env.FRONTEND_URL || '').split(',').map((o) => o.trim()).filter(Boolean),
];

app.use(cors({
  origin: (origin, callback) => {
    // Requests without an Origin header (curl, server-to-server, Stripe webhooks) are allowed
    if (!origin || allowedOrigins.includes(origin)) return callback(null, true);
    return callback(new Error(`CORS: origin not allowed: ${origin}`));
  },
  credentials: true,
}));
const paymentRoutes = require('./routes/payments');
app.use(
  '/api/payments/webhook',
  express.raw({ type: 'application/json' })
);
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true }));
app.use(morgan('dev'));

// ─── ROUTES ───────────────────────────────────────────────────
const authRoutes        = require('./routes/auth');
const projectRoutes     = require('./routes/projects');
const orgRoutes         = require('./routes/organizations');
const userRoutes        = require('./routes/users');
const analysisRoutes    = require('./routes/analysis');
const teamRoutes        = require('./routes/teams');
const superadminRoutes  = require('./routes/superadmin');
const activityRoutes    = require('./routes/activity');
const invitationRoutes  = require('./routes/invitations');

app.use('/api/auth',        authRoutes);
app.use('/api/projects',    projectRoutes);
app.use('/api/orgs',        orgRoutes);
app.use('/api/users',       userRoutes);
app.use('/api/analysis',    analysisRoutes);
app.use('/api/teams',       teamRoutes);
app.use('/api/superadmin',  superadminRoutes);
app.use('/api/activity',    activityRoutes);
app.use('/api/invitations', invitationRoutes);
app.use('/api/payments',    paymentRoutes);

// ─── HEALTH CHECK ─────────────────────────────────────────────
app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', timestamp: new Date().toISOString() });
});

// ─── 404 HANDLER ──────────────────────────────────────────────
app.use((req, res) => {
  res.status(404).json({ error: 'Route not found' });
});

// ─── GLOBAL ERROR HANDLER ─────────────────────────────────────
app.use((err, req, res, next) => {
  console.error('Server Error:', err.stack);
  res.status(err.status || 500).json({
    error: err.message || 'Internal server error',
    ...(process.env.NODE_ENV === 'development' && { stack: err.stack })
  });
});

// ─── START SERVER ─────────────────────────────────────────────
const PORT = process.env.PORT || 5001;
app.listen(PORT, () => {
  console.log(`\n🚀 FortifyLens MOBILE Backend running on http://localhost:${PORT}`);
  console.log(`📖 Health check: http://localhost:${PORT}/api/health\n`);
});

module.exports = app;
