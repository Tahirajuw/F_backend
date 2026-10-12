// ============================================================
// FortifyLens — Auth Routes
// Handles profile creation, fetching, and token verification
// ============================================================

const express = require('express');
const router  = express.Router();
const { db }  = require('../../config/firebase');
const { verifyToken } = require('../middleware/auth');
const { FieldValue } = require('firebase-admin/firestore');

/**
 * POST /api/auth/profile
 * Creates or updates a user profile in Firestore after Firebase signup.
 * Called from frontend Signup.tsx immediately after signup.
 * No auth required — user just signed up and may not have a token yet.
 *
 * Body: { uid, email, fullName, role, orgId? }
 */
router.post('/profile', async (req, res) => {
  try {
    const { uid, email, fullName, role = 'user', orgId } = req.body;

    if (!uid || !email) {
      return res.status(400).json({ error: 'uid and email are required' });
    }

    // For individual users: orgId = their own uid (personal workspace)
    // For org_admin: orgId = passed in from orgsApi.create response
    // For employee: orgId = from invitation verification
    const resolvedOrgId = orgId || uid;

    await db.collection('users').doc(uid).set({
      uid,
      email:     email.toLowerCase().trim(),
      fullName:  fullName || '',
      role,
      orgId:     resolvedOrgId,  // CRITICAL — this is what auth middleware reads
      createdAt: FieldValue.serverTimestamp(),
      updatedAt: FieldValue.serverTimestamp(),
    }, { merge: true });

    res.json({ success: true, uid, orgId: resolvedOrgId });
  } catch (err) {
    console.error('Save profile error:', err);
    res.status(500).json({ error: 'Failed to save profile' });
  }
});

/**
 * GET /api/auth/me
 * Returns the current user's profile from Firestore.
 */
router.get('/me', verifyToken, async (req, res) => {
  try {
    const userDoc = await db.collection('users').doc(req.user.uid).get();
    if (!userDoc.exists) {
      return res.status(404).json({ error: 'User profile not found' });
    }
    res.json({ user: { id: userDoc.id, ...userDoc.data() } });
  } catch (err) {
    console.error('Get me error:', err);
    res.status(500).json({ error: 'Failed to fetch profile' });
  }
});

/**
 * PUT /api/auth/me
 * Updates the current user's profile.
 * Body: { fullName?, phoneNumber?, avatarUrl? }
 */
router.put('/me', verifyToken, async (req, res) => {
  try {
    const allowed = ['fullName', 'phoneNumber', 'avatarUrl', 'department', 'jobTitle'];
    const updates = {};
    allowed.forEach(key => {
      if (req.body[key] !== undefined) updates[key] = req.body[key];
    });
    updates.updatedAt = FieldValue.serverTimestamp();

    await db.collection('users').doc(req.user.uid).update(updates);
    res.json({ success: true });
  } catch (err) {
    console.error('Update me error:', err);
    res.status(500).json({ error: 'Failed to update profile' });
  }
});

/**
 * POST /api/auth/verify-token
 * Simple token validity check.
 */
router.post('/verify-token', verifyToken, (req, res) => {
  res.json({ valid: true, user: req.user });
});

module.exports = router;