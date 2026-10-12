// ============================================================
// FortifyLens Mobile Backend — Analysis Routes (READ/DECISION ONLY)
//
// IMPORTANT: This is the MOBILE APP's backend copy. It shares the
// exact same Firebase project & database as the web app's backend
// (fortifylens-cba3f) — same organizations/projects/versions data.
//
// By design, this copy does NOT include the endpoints that RUN
// analysis (requirements/threats/code/dependencies/phase-mapping).
// Analysis is only ever triggered from the web app. This file only
// keeps the endpoints mobile actually needs: viewing phase status,
// approving/rejecting phases, assigning vulnerabilities, and
// notifications. See the web app's backend for the full analysis
// engine.
// ============================================================

const express = require('express');
const router  = express.Router();
const { db }  = require('../../config/firebase');
const { verifyToken } = require('../middleware/auth');
const { FieldValue } = require('firebase-admin/firestore');

// Personal projects live under users/{uid}/projects (matches the web
// app's own data model); org-assigned/managed projects live under
// organizations/{orgId}/projects. Try personal first, then org — this
// mirrors the same helper in projects.js.
async function findProjectRef(req, projectId) {
  const personalRef = db.collection('users').doc(req.user.uid).collection('projects').doc(projectId);
  const personalDoc = await personalRef.get();
  if (personalDoc.exists) return personalRef;

  const orgId = req.user?.orgId;
  if (orgId) {
    const orgRef = db.collection('organizations').doc(orgId).collection('projects').doc(projectId);
    const orgDoc = await orgRef.get();
    if (orgDoc.exists) return orgRef;
  }
  return null;
}


// ── Helper: calculate + update project progress based on completed phases ──
// Progress = (completed phases / 5 total phases) × 100
// Phases: requirement, design, development, sca, crossphase
const SDLC_PHASES = ['requirement', 'design', 'development', 'sca', 'crossphase'];

async function recalculateProgress(orgId, projectId) {
  try {
    const phasesSnap = await db
      .collection('organizations').doc(orgId)
      .collection('projects').doc(projectId)
      .collection('phases')
      .get();

    const approvedPhases  = new Set(phasesSnap.docs.filter(d => d.data().status === 'completed').map(d => d.id));
    const submittedPhases = new Set(phasesSnap.docs.filter(d => d.data().status === 'submitted').map(d => d.id));
    const allActivePhases = new Set([...approvedPhases, ...submittedPhases]);

    // Progress: approved phases count fully, submitted count as 80% (pending review)
    const progress = Math.round(
      ((approvedPhases.size * 1.0 + submittedPhases.size * 0.8) / SDLC_PHASES.length) * 100
    );

    // currentPhase = first phase not yet submitted or approved
    const currentPhase = SDLC_PHASES.find(p => !allActivePhases.has(p)) || 'completed';
    const status = approvedPhases.size >= SDLC_PHASES.length ? 'completed' : 'in-progress';

    await db
      .collection('organizations').doc(orgId)
      .collection('projects').doc(projectId)
      .set({ progress, currentPhase, status, updatedAt: FieldValue.serverTimestamp() }, { merge: true });

    return progress;
  } catch (err) {
    console.error('[recalculateProgress] error:', err);
    return null;
  }
}

/**
 * POST /api/analysis/assign-vulnerability
 * Org admin assigns a vulnerability to a team member
 */
router.post('/assign-vulnerability', verifyToken, async (req, res) => {
  try {
    const { projectId, vulnId, assignToUid, note } = req.body;
    const orgId = req.user?.orgId;
    if (!orgId) return res.status(403).json({ error: 'No org context' });
    if (!projectId || !vulnId || !assignToUid) {
      return res.status(400).json({ error: 'projectId, vulnId and assignToUid required' });
    }

    const vulnRef = db.collection('organizations').doc(orgId)
      .collection('projects').doc(projectId)
      .collection('vulnerabilities').doc(vulnId);

    const vulnSnap = await vulnRef.get();
    if (!vulnSnap.exists) return res.status(404).json({ error: 'Vulnerability not found' });

    // Get assignee name from users collection
    const assigneeSnap = await db.collection('users').doc(assignToUid).get();
    const assigneeName = assigneeSnap.exists
      ? (assigneeSnap.data().fullName || assigneeSnap.data().email)
      : assignToUid;

    await vulnRef.update({
      assignedTo:     assignToUid,
      assignedToName: assigneeName,
      assignedBy:     req.user.uid,
      assignedAt:     FieldValue.serverTimestamp(),
      assignNote:     note || '',
    });

    // Send notification to assignee
    await db.collection('users').doc(assignToUid).collection('notifications').add({
      type:      'vulnerability_assigned',
      projectId,
      vulnId,
      title:     vulnSnap.data().title || 'Vulnerability',
      severity:  vulnSnap.data().severity || 'Medium',
      fromName:  req.user.email,
      note:      note || '',
      read:      false,
      createdAt: FieldValue.serverTimestamp(),
    });

    await db.collection('activityLogs').add({
      orgId,
      userId:   req.user.uid,
      userName: req.user.email,
      action:   `Assigned vulnerability "${vulnSnap.data().title}" to ${assigneeName}`,
      type:     'info',
      createdAt: FieldValue.serverTimestamp(),
    });

    res.json({ success: true, assignedToName: assigneeName });
  } catch (err) {
    console.error('assign-vulnerability error:', err);
    res.status(500).json({ error: 'Failed to assign vulnerability' });
  }
});

/**
 * POST /api/analysis/approve-phase
 * Org admin or team lead approves a submitted phase — marks it 'completed'
 * and triggers progress recalculation.
 */
router.post('/approve-phase', verifyToken, async (req, res) => {
  try {
    const { projectId, phase } = req.body;
    const orgId = req.user?.orgId;
    if (!orgId) return res.status(403).json({ error: 'No org context' });
    if (!projectId || !phase) return res.status(400).json({ error: 'projectId and phase required' });

    // Only org_admin or team lead can approve
    if (req.user.role !== 'org_admin' && req.user.role !== 'superadmin') {
      // Check if user is team lead for this project
      const teamsSnap = await db.collection('organizations').doc(orgId).collection('teams')
        .where('projectId', '==', projectId).get();
      const isLead = teamsSnap.docs.some(d => d.data().leadUserId === req.user.uid);
      if (!isLead) return res.status(403).json({ error: 'Only org admin or team lead can approve phases' });
    }

    await db.collection('organizations').doc(orgId)
      .collection('projects').doc(projectId)
      .collection('phases').doc(phase)
      .set({ status: 'completed', approvedBy: req.user.uid, approvedAt: FieldValue.serverTimestamp() }, { merge: true });

    const progress = await recalculateProgress(orgId, projectId);

    await db.collection('activityLogs').add({
      orgId,
      userId: req.user.uid,
      userName: req.user.email,
      action: `Approved phase "${phase}" for project`,
      type: 'success',
      createdAt: FieldValue.serverTimestamp(),
    });

    res.json({ success: true, progress });
  } catch (err) {
    console.error('approve-phase error:', err);
    res.status(500).json({ error: 'Failed to approve phase' });
  }
});

/**
 * POST /api/analysis/reject-phase
 * Org admin or team lead rejects a submitted phase — sets it back to 'needs-revision'
 * with a reason, so the employee knows to redo it.
 */
router.post('/reject-phase', verifyToken, async (req, res) => {
  try {
    const { projectId, phase, reason } = req.body;
    const orgId = req.user?.orgId;
    if (!orgId) return res.status(403).json({ error: 'No org context' });
    if (!projectId || !phase) return res.status(400).json({ error: 'projectId and phase required' });

    if (req.user.role !== 'org_admin' && req.user.role !== 'superadmin') {
      const teamsSnap = await db.collection('organizations').doc(orgId).collection('teams')
        .where('projectId', '==', projectId).get();
      const isLead = teamsSnap.docs.some(d => d.data().leadUserId === req.user.uid);
      if (!isLead) return res.status(403).json({ error: 'Only org admin or team lead can reject phases' });
    }

    await db.collection('organizations').doc(orgId)
      .collection('projects').doc(projectId)
      .collection('phases').doc(phase)
      .set({ status: 'needs-revision', rejectedBy: req.user.uid, rejectedAt: FieldValue.serverTimestamp(), rejectionReason: reason || '' }, { merge: true });

    await recalculateProgress(orgId, projectId);

    // Notify employees on the team
    const teamsSnap = await db.collection('organizations').doc(orgId).collection('teams')
      .where('projectId', '==', projectId).get();
    const memberIds = teamsSnap.docs.flatMap(d => d.data().memberIds ?? []).filter(Boolean);
    for (const memberId of memberIds) {
      await db.collection('users').doc(memberId).collection('notifications').add({
        type: 'phase_rejected',
        projectId,
        phase,
        reason: reason || '',
        fromName: req.user.email,
        read: false,
        createdAt: FieldValue.serverTimestamp(),
      });
    }

    await db.collection('activityLogs').add({
      orgId,
      userId: req.user.uid,
      userName: req.user.email,
      action: `Rejected phase "${phase}" — needs revision${reason ? ': ' + reason : ''}`,
      type: 'warning',
      createdAt: FieldValue.serverTimestamp(),
    });

    res.json({ success: true });
  } catch (err) {
    console.error('reject-phase error:', err);
    res.status(500).json({ error: 'Failed to reject phase' });
  }
});

/**
 * GET /api/analysis/phase-status/:projectId
 * Returns all phases with their status for an org project.
 * Used by UserDashboard to enforce phase locking.
 */
router.get('/phase-status/:projectId', verifyToken, async (req, res) => {
  try {
    const projectRef = await findProjectRef(req, req.params.projectId);
    if (!projectRef) return res.status(404).json({ error: 'Project not found' });

    const phasesSnap = await projectRef.collection('phases').get();

    const phases = {};
    phasesSnap.docs.forEach(d => {
      phases[d.id] = {
        status: d.data().status,
        completion: d.data().completion,
        submittedBy: d.data().submittedBy,
        approvedBy: d.data().approvedBy,
        rejectionReason: d.data().rejectionReason,
      };
    });

    // Fetch unread notifications for this employee
    // Using single-field filter to avoid composite index requirement
    let notifications = [];
    try {
      const notifSnap = await db.collection('users').doc(req.user.uid)
        .collection('notifications')
        .where('read', '==', false)
        .get();
      // Filter by projectId in memory to avoid composite index
      notifications = notifSnap.docs
        .map(d => ({ id: d.id, ...d.data() }))
        .filter(n => !n.projectId || n.projectId === req.params.projectId);
    } catch (notifErr) {
      // Fallback: fetch all notifications without filter
      try {
        const allNotifSnap = await db.collection('users').doc(req.user.uid)
          .collection('notifications').limit(30).get();
        notifications = allNotifSnap.docs
          .map(d => ({ id: d.id, ...d.data() }))
          .filter(n => !n.read && (!n.projectId || n.projectId === req.params.projectId));
      } catch (_) { notifications = []; }
    }

    res.json({ success: true, phases, notifications });
  } catch (err) {
    console.error('phase-status error:', err);
    res.status(500).json({ error: 'Failed to fetch phase status' });
  }
});

/**
 * POST /api/analysis/mark-notification-read
 */
router.post('/mark-notification-read', verifyToken, async (req, res) => {
  try {
    const { notificationId } = req.body;
    await db.collection('users').doc(req.user.uid)
      .collection('notifications').doc(notificationId)
      .update({ read: true });
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: 'Failed to mark read' });
  }
});

module.exports = router;