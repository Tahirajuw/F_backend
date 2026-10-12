// ============================================================
// FortifyLens — Organizations Routes
// Org creation, management, members, subscription plans
// ============================================================

const express = require('express');
const router  = express.Router();
const { db }  = require('../../config/firebase');
const { verifyToken, requireRole } = require('../middleware/auth');
const { validateRequired, validateEmail, sanitizeString } = require('../middleware/validate');
const { FieldValue } = require('firebase-admin/firestore');

/**
 * GET /api/orgs
 * Returns all organizations (superadmin only).
 */
router.get('/', verifyToken, requireRole('superadmin'), async (req, res) => {
  try {
    const snap = await db.collection('organizations').orderBy('createdAt', 'desc').get();
    res.json({ organizations: snap.docs.map(d => ({ id: d.id, ...d.data() })) });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Failed to fetch organizations' });
  }
});

/**
 * GET /api/orgs/:orgId
 * Returns a single organization.
 */
router.get('/:orgId', verifyToken, async (req, res) => {
  try {
    // Users can only see their own org; superadmins can see any
    if (req.user.role !== 'superadmin' && req.user.orgId !== req.params.orgId) {
      return res.status(403).json({ error: 'Access denied' });
    }
    const doc = await db.collection('organizations').doc(req.params.orgId).get();
    if (!doc.exists) return res.status(404).json({ error: 'Organization not found' });
    res.json({ organization: { id: doc.id, ...doc.data() } });
  } catch (err) {
    res.status(500).json({ error: 'Failed to fetch organization' });
  }
});

/**
 * POST /api/orgs
 * Creates a new organization (called during org_admin signup).
 * Body: { name, industry, orgSize, phoneNumber?, adminUid }
 */
router.post('/', verifyToken, async (req, res) => {
  try {
    const { name, industry, orgSize, phoneNumber, adminUid } = req.body;
    const check = validateRequired(['name', 'industry', 'orgSize'], req.body);
    if (!check.valid) return res.status(400).json({ error: check.error });

    const orgData = {
      name:        sanitizeString(name, 150),
      industry:    sanitizeString(industry, 100),
      orgSize:     sanitizeString(orgSize, 50),
      adminUid:    adminUid || req.user.uid,
      status:      'active',
      currentPlan: 'Starter',
      ...(phoneNumber && { phoneNumber: sanitizeString(phoneNumber, 20) }),
      createdAt:   FieldValue.serverTimestamp(),
      updatedAt:   FieldValue.serverTimestamp(),
    };

    const ref = await db.collection('organizations').add(orgData);

    // Link user to org
    await db.collection('users').doc(adminUid || req.user.uid).update({
      orgId: ref.id,
      role:  'org_admin',
    });

    await db.collection('activityLogs').add({
      orgId:    ref.id,
      userId:   req.user.uid,
      userName: req.user.email,
      action:   `Organization "${name}" created`,
      type:     'success',
      createdAt: FieldValue.serverTimestamp(),
    });

    res.status(201).json({ success: true, orgId: ref.id, message: 'Organization created' });
  } catch (err) {
    console.error('Create org error:', err);
    res.status(500).json({ error: 'Failed to create organization' });
  }
});

/**
 * PUT /api/orgs/:orgId
 * Updates organization details.
 */
router.put('/:orgId', verifyToken, requireRole('org_admin', 'superadmin'), async (req, res) => {
  try {
    const allowed = ['name', 'industry', 'orgSize', 'phoneNumber', 'currentPlan'];
    const updates = {};
    allowed.forEach(k => { if (req.body[k] !== undefined) updates[k] = req.body[k]; });
    updates.updatedAt = FieldValue.serverTimestamp();

    await db.collection('organizations').doc(req.params.orgId).update(updates);
    res.json({ success: true, message: 'Organization updated' });
  } catch (err) {
    res.status(500).json({ error: 'Failed to update organization' });
  }
});

/**
 * PATCH /api/orgs/:orgId/status
 * Suspend or activate an organization (superadmin only).
 * Body: { status: 'active' | 'suspended' }
 */
router.patch('/:orgId/status', verifyToken, requireRole('superadmin'), async (req, res) => {
  try {
    const { status } = req.body;
    if (!['active', 'suspended'].includes(status)) {
      return res.status(400).json({ error: 'status must be active or suspended' });
    }
    await db.collection('organizations').doc(req.params.orgId).update({ status });
    res.json({ success: true, message: `Organization ${status}` });
  } catch (err) {
    res.status(500).json({ error: 'Failed to update organization status' });
  }
});

// ── MEMBERS ──────────────────────────────────────────────────

/**
 * GET /api/orgs/:orgId/members
 */
router.get('/:orgId/members', verifyToken, async (req, res) => {
  try {
    if (req.user.role !== 'superadmin' && req.user.orgId !== req.params.orgId) {
      return res.status(403).json({ error: 'Access denied' });
    }
    const snap = await db
      .collection('organizations').doc(req.params.orgId)
      .collection('members')
      .orderBy('joinedAt', 'desc')
      .get();
    res.json({ members: snap.docs.map(d => ({ id: d.id, ...d.data() })) });
  } catch (err) {
    res.status(500).json({ error: 'Failed to fetch members' });
  }
});

/**
 * POST /api/orgs/:orgId/members
 * Adds a member to the organization.
 */
router.post('/:orgId/members', verifyToken, requireRole('org_admin', 'superadmin'), async (req, res) => {
  try {
    const { userId, email, fullName, jobTitle, department } = req.body;
    const check = validateRequired(['email', 'fullName'], req.body);
    if (!check.valid) return res.status(400).json({ error: check.error });
    if (!validateEmail(email)) return res.status(400).json({ error: 'Invalid email' });

    const ref = await db
      .collection('organizations').doc(req.params.orgId)
      .collection('members')
      .add({
        userId:     userId || '',
        email:      email.toLowerCase().trim(),
        fullName:   sanitizeString(fullName, 100),
        jobTitle:   sanitizeString(jobTitle || '', 100),
        department: sanitizeString(department || '', 100),
        status:     'active',
        joinedAt:   FieldValue.serverTimestamp(),
      });

    res.status(201).json({ success: true, memberId: ref.id });
  } catch (err) {
    res.status(500).json({ error: 'Failed to add member' });
  }
});

/**
 * PATCH /api/orgs/:orgId/members/:memberId/status
 */
router.patch('/:orgId/members/:memberId/status', verifyToken, requireRole('org_admin', 'superadmin'), async (req, res) => {
  try {
    const { status } = req.body;
    const allowed = ['active', 'offline', 'suspended'];
    if (!allowed.includes(status)) return res.status(400).json({ error: 'Invalid status' });

    await db
      .collection('organizations').doc(req.params.orgId)
      .collection('members').doc(req.params.memberId)
      .update({ status });

    res.json({ success: true, message: `Member status updated to ${status}` });
  } catch (err) {
    res.status(500).json({ error: 'Failed to update member status' });
  }
});

/**
 * PATCH /api/orgs/:orgId/members/:memberId
 * Edits a member's name, job title, and department.
 * (Added for the mobile app's Member Profile "Edit" screen — this
 * endpoint did not exist before, only status changes did.)
 */
router.patch('/:orgId/members/:memberId', verifyToken, requireRole('org_admin', 'superadmin'), async (req, res) => {
  try {
    if (req.user.role !== 'superadmin' && req.user.orgId !== req.params.orgId) {
      return res.status(403).json({ error: 'Access denied' });
    }
    const allowed = ['fullName', 'jobTitle', 'department'];
    const updates = {};
    allowed.forEach(key => {
      if (req.body[key] !== undefined) updates[key] = sanitizeString(req.body[key], 100);
    });
    if (Object.keys(updates).length === 0) {
      return res.status(400).json({ error: 'No valid fields to update' });
    }
    updates.updatedAt = FieldValue.serverTimestamp();

    const memberRef = db
      .collection('organizations').doc(req.params.orgId)
      .collection('members').doc(req.params.memberId);

    const doc = await memberRef.get();
    if (!doc.exists) return res.status(404).json({ error: 'Member not found' });

    await memberRef.update(updates);
    res.json({ success: true });
  } catch (err) {
    console.error('Update member error:', err);
    res.status(500).json({ error: 'Failed to update member' });
  }
});

/**
 * PATCH /api/orgs/:orgId/members/:memberId/role
 * Changes a member's system access role — Employee <-> Org Admin.
 * (Added for the mobile app's "Role Management" section.)
 *
 * SAFETY:
 * - Only 'employee' or 'org_admin' are accepted here. Nothing that calls
 *   this endpoint can ever grant 'superadmin' — that's a platform-level
 *   role with no self-service path, by design.
 * - A caller can never change their OWN role through this endpoint —
 *   this prevents an org_admin from accidentally locking themselves
 *   (or the whole org) out by demoting themselves with no one else
 *   around to undo it.
 * - Updates BOTH the members/{memberId} doc (what the UI displays) AND
 *   users/{uid}.role (what auth.js's verifyToken actually reads on every
 *   request) — updating only the members doc would just be cosmetic and
 *   wouldn't change what that person can actually do.
 */
router.patch('/:orgId/members/:memberId/role', verifyToken, requireRole('org_admin', 'superadmin'), async (req, res) => {
  try {
    if (req.user.role !== 'superadmin' && req.user.orgId !== req.params.orgId) {
      return res.status(403).json({ error: 'Access denied' });
    }
    const { role } = req.body;
    if (!['employee', 'org_admin'].includes(role)) {
      return res.status(400).json({ error: 'Role must be employee or org_admin' });
    }

    const memberRef = db
      .collection('organizations').doc(req.params.orgId)
      .collection('members').doc(req.params.memberId);
    const doc = await memberRef.get();
    if (!doc.exists) return res.status(404).json({ error: 'Member not found' });
    const memberData = doc.data();

    // Invited-via-app members have their Firestore doc ID equal to their
    // auth uid; directly-added members store it in `uid` or `userId`.
    const targetUid = memberData.uid || memberData.userId || req.params.memberId;

    if (targetUid === req.user.uid) {
      return res.status(400).json({ error: "You can't change your own role — ask another admin to do this" });
    }

    await memberRef.update({ role, updatedAt: FieldValue.serverTimestamp() });

    const userDoc = await db.collection('users').doc(targetUid).get();
    if (userDoc.exists) {
      await db.collection('users').doc(targetUid).update({ role, updatedAt: FieldValue.serverTimestamp() });
    }
    // If there's no linked users/{uid} doc (a directly-added member with no
    // real account yet), the members doc still updates — access itself has
    // nothing to change yet since they can't log in either way.

    res.json({ success: true, appliedToAccount: userDoc.exists });
  } catch (err) {
    console.error('Update member role error:', err);
    res.status(500).json({ error: 'Failed to update member role' });
  }
});

/**
 * DELETE /api/orgs/:orgId/members/:memberId
 * Removes a member from the organization's team roster AND revokes
 * their access (resets them back to an individual account) — just
 * removing the list entry alone would not stop them logging in, since
 * auth middleware reads role/orgId from users/{uid}, not this list.
 * (Added for the mobile app's "Remove from organization" action —
 * this endpoint did not exist before.)
 */
router.delete('/:orgId/members/:memberId', verifyToken, requireRole('org_admin', 'superadmin'), async (req, res) => {
  try {
    if (req.user.role !== 'superadmin' && req.user.orgId !== req.params.orgId) {
      return res.status(403).json({ error: 'Access denied' });
    }
    const memberRef = db
      .collection('organizations').doc(req.params.orgId)
      .collection('members').doc(req.params.memberId);

    const doc = await memberRef.get();
    if (!doc.exists) return res.status(404).json({ error: 'Member not found' });
    const memberData = doc.data();

    await memberRef.delete();

    // Also revoke their actual access — auth middleware reads role/orgId
    // from users/{uid}, not from this members list, so just deleting the
    // member entry alone would NOT stop them logging in and still seeing
    // this org's projects. Reset them back to an individual account.
    if (memberData.userId) {
      await db.collection('users').doc(memberData.userId).update({
        role: 'user',
        orgId: memberData.userId,
        updatedAt: FieldValue.serverTimestamp(),
      }).catch(() => {
        // Non-fatal — the user doc may not exist if they never completed signup
      });
    }

    res.json({ success: true });
  } catch (err) {
    console.error('Remove member error:', err);
    res.status(500).json({ error: 'Failed to remove member' });
  }
});

// ── SUBSCRIPTION PLANS ────────────────────────────────────────

/**
 * GET /api/orgs/plans/all
 * Returns all subscription plan configs.
 */
router.get('/plans/all', verifyToken, async (req, res) => {
  try {
    const snap = await db.collection('subscriptionPlans').get();
    if (snap.empty) {
      // Seed default plans if none exist
      const defaultPlans = [
        { name: 'Starter',    priceMonthly: 0,    isEnabled: true,  isPopular: false, maxUsers: 5,    maxProjects: 3,   features: ['Requirement Analysis', '3 Projects', '5 Team Members', 'Basic Reports'] },
        { name: 'Business',   priceMonthly: 99,   isEnabled: true,  isPopular: true,  maxUsers: 25,   maxProjects: 15,  features: ['All Starter features', 'STRIDE Threat Modeling', 'Code SAST Scanner', '25 Team Members', 'Priority Support'] },
        { name: 'Enterprise', priceMonthly: null, isEnabled: true,  isPopular: false, maxUsers: null, maxProjects: null, features: ['All Business features', 'Unlimited Projects', 'Custom Compliance', 'Dedicated Support', 'SLA Guarantee'] },
      ];
      const batch = db.batch();
      const refs = [];
      defaultPlans.forEach(plan => {
        const ref = db.collection('subscriptionPlans').doc();
        batch.set(ref, plan);
        refs.push({ id: ref.id, ...plan });
      });
      await batch.commit();
      return res.json({ plans: refs });
    }
    res.json({ plans: snap.docs.map(d => ({ id: d.id, ...d.data() })) });
  } catch (err) {
    res.status(500).json({ error: 'Failed to fetch plans' });
  }
});

/**
 * PUT /api/orgs/plans/:planId
 * Updates a subscription plan (superadmin only).
 */
router.put('/plans/:planId', verifyToken, requireRole('superadmin'), async (req, res) => {
  try {
    const allowed = ['isEnabled', 'priceMonthly', 'description', 'maxUsers', 'maxProjects', 'features'];
    const updates = {};
    allowed.forEach(k => { if (req.body[k] !== undefined) updates[k] = req.body[k]; });
    await db.collection('subscriptionPlans').doc(req.params.planId).update(updates);
    res.json({ success: true, message: 'Plan updated' });
  } catch (err) {
    res.status(500).json({ error: 'Failed to update plan' });
  }
});

module.exports = router;