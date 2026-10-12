// ============================================================
// FortifyLens — Projects Routes (UPDATED — data model fix)
//
// IMPORTANT FIX (this update):
// The web app stores a user's OWN self-created projects under
// users/{uid}/projects — it never writes personal projects into
// organizations/{orgId}/projects, even for employees. This backend was
// previously writing ALL projects (including personal ones) under
// organizations/{orgId}/projects, which meant a project created on
// mobile was invisible on web and vice versa for individual/employee
// accounts. This version matches the web app's actual data model:
//
//   - org_admin / superadmin  -> organizations/{orgId}/projects
//     (org-wide project management -- unchanged)
//   - user / employee         -> users/{uid}/projects
//     (personal, self-created projects -- now matches web)
//
// Org-assigned projects (what an employee sees under "Organization
// Projects", assigned via a team) still live under
// organizations/{orgId}/projects and are reached via
// GET /api/teams/my-projects (teams.js) -- that path is unaffected.
//
// For single-project routes (GET/PUT/DELETE :projectId and its
// subcollections), we don't know in advance which collection a given
// ID lives in -- so we check the personal collection first, then fall
// back to the org collection. This lets an employee open BOTH their
// own projects and an org-assigned project through the same routes.
// ============================================================

const express = require('express');
const router  = express.Router();
const { db }  = require('../../config/firebase');
const { verifyToken, requireRole } = require('../middleware/auth');
const {
  validateRequired,
  validateProjectDomain,
  validateProjectPhase,
  sanitizeString,
} = require('../middleware/validate');
const { FieldValue } = require('firebase-admin/firestore');

function resolveOrgId(req) {
  return req.params.orgId || req.user.orgId || null;
}

function isOrgManaged(req) {
  return req.user.role === 'org_admin' || req.user.role === 'superadmin';
}

// The collection a NEW project or a LIST of "my projects" belongs in
function myProjectsCollection(req) {
  if (isOrgManaged(req)) {
    const orgId = resolveOrgId(req);
    if (!orgId) return null;
    return db.collection('organizations').doc(orgId).collection('projects');
  }
  return db.collection('users').doc(req.user.uid).collection('projects');
}

// For a single project by ID: try the personal collection first, then
// fall back to the org collection (covers org-assigned projects an
// employee is viewing, and lets an org_admin reach any project too).
async function findProjectRef(req, projectId) {
  const personalRef = db.collection('users').doc(req.user.uid).collection('projects').doc(projectId);
  const personalDoc = await personalRef.get();
  if (personalDoc.exists) return { ref: personalRef, doc: personalDoc, isPersonal: true };

  const orgId = resolveOrgId(req);
  if (orgId) {
    const orgRef = db.collection('organizations').doc(orgId).collection('projects').doc(projectId);
    const orgDoc = await orgRef.get();
    if (orgDoc.exists) return { ref: orgRef, doc: orgDoc, isPersonal: false };
  }
  return { ref: null, doc: null, isPersonal: false };
}

/**
 * GET /api/projects
 */
router.get('/', verifyToken, async (req, res) => {
  try {
    const col = myProjectsCollection(req);
    if (!col) return res.status(400).json({ error: 'No orgId found for user' });

    // NOTE: no .orderBy('createdAt') here on purpose — Firestore silently
    // excludes documents that are missing the field being ordered by.
    // Older/legacy project docs without a clean createdAt would just
    // vanish from results. Sorting in-memory instead guarantees every
    // project the user has ever created still shows up.
    const snap = await col.get();
    const projects = snap.docs.map(d => ({ id: d.id, ...d.data() }));
    projects.sort((a, b) => {
      const at = a.createdAt?._seconds ?? a.createdAt?.seconds ?? 0;
      const bt = b.createdAt?._seconds ?? b.createdAt?.seconds ?? 0;
      return bt - at;
    });
    res.json({ projects });
  } catch (err) {
    console.error('Get projects error:', err);
    res.status(500).json({ error: 'Failed to fetch projects' });
  }
});

/**
 * GET /api/projects/:projectId
 */
router.get('/:projectId', verifyToken, async (req, res) => {
  try {
    const { ref: projectRef, doc: projectDoc } = await findProjectRef(req, req.params.projectId);
    if (!projectRef) return res.status(404).json({ error: 'Project not found' });

    const [phasesSnap, vulnsSnap, versionsSnap] = await Promise.all([
      projectRef.collection('phases').get(),
      projectRef.collection('vulnerabilities').get(),
      projectRef.collection('versions').orderBy('createdAt', 'desc').limit(1).get(),
    ]);

    const analyzedPhases = phasesSnap.docs
      .filter(d => d.data().status === 'completed')
      .map(d => d.data().phase);

    res.json({
      project: { id: projectDoc.id, ...projectDoc.data() },
      phases:  phasesSnap.docs.map(d => ({ id: d.id, ...d.data() })),
      vulnerabilityCount: vulnsSnap.size,
      analyzedPhases,
      latestVersion: versionsSnap.empty ? null : { id: versionsSnap.docs[0].id, ...versionsSnap.docs[0].data() },
    });
  } catch (err) {
    console.error('Get project error:', err);
    res.status(500).json({ error: 'Failed to fetch project' });
  }
});

/**
 * POST /api/projects
 */
router.post('/', verifyToken, async (req, res) => {
  try {
    const col = myProjectsCollection(req);
    if (!col) return res.status(400).json({ error: 'No orgId found for user' });
    const orgId = resolveOrgId(req);

    const { name, description, domain = 'web-application', currentPhase = 'requirement', teamId } = req.body;

    const check = validateRequired(['name'], req.body);
    if (!check.valid) return res.status(400).json({ error: check.error });

    if (domain && !validateProjectDomain(domain)) {
      return res.status(400).json({ error: 'Invalid project domain' });
    }
    if (!validateProjectPhase(currentPhase)) {
      return res.status(400).json({ error: 'Invalid project phase' });
    }

    const projectData = {
      orgId: orgId || req.user.uid,
      createdBy:    req.user.uid,
      name:         sanitizeString(name, 150),
      description:  sanitizeString(description || '', 500),
      domain,
      currentPhase,
      status:       'in-progress',
      progress:     0,
      riskScore:    0,
      versionCount: 0,
      ...(teamId && { teamId }),
      createdAt:    FieldValue.serverTimestamp(),
      updatedAt:    FieldValue.serverTimestamp(),
    };

    const projectRef = await col.add(projectData);

    const phases = ['requirement', 'design', 'development'];
    const batch = db.batch();
    phases.forEach(phase => {
      const phaseRef = projectRef.collection('phases').doc(phase);
      batch.set(phaseRef, {
        phase,
        completion:         0,
        status:             phase === currentPhase ? 'in-progress' : 'pending',
        vulnerabilityCount: 0,
        analysisData:       null,
        latestVersionId:    null,
        createdAt:          FieldValue.serverTimestamp(),
      });
    });
    await batch.commit();

    if (orgId) {
      await db.collection('activityLogs').add({
        orgId,
        userId:    req.user.uid,
        userName:  req.user.email,
        action:    `Created project: ${name}`,
        type:      'success',
        createdAt: FieldValue.serverTimestamp(),
      }).catch(() => {});
    }

    res.status(201).json({
      success:   true,
      projectId: projectRef.id,
      message:   'Project created successfully',
    });
  } catch (err) {
    console.error('Create project error:', err);
    res.status(500).json({ error: 'Failed to create project' });
  }
});

/**
 * PUT /api/projects/:projectId
 */
router.put('/:projectId', verifyToken, async (req, res) => {
  try {
    const { ref: projectRef } = await findProjectRef(req, req.params.projectId);
    if (!projectRef) return res.status(404).json({ error: 'Project not found' });

    const allowed = ['name', 'description', 'domain', 'currentPhase', 'status', 'progress', 'riskScore', 'teamId', 'lastScanAt'];
    const updates = {};
    allowed.forEach(key => {
      if (req.body[key] !== undefined) updates[key] = req.body[key];
    });
    updates.updatedAt = FieldValue.serverTimestamp();

    await projectRef.update(updates);
    res.json({ success: true, message: 'Project updated' });
  } catch (err) {
    console.error('Update project error:', err);
    res.status(500).json({ error: 'Failed to update project' });
  }
});

/**
 * DELETE /api/projects/:projectId
 * Org admins can delete any org project; anyone can delete their own
 * personal project.
 */
router.delete('/:projectId', verifyToken, async (req, res) => {
  try {
    const { ref: projectRef, isPersonal } = await findProjectRef(req, req.params.projectId);
    if (!projectRef) return res.status(404).json({ error: 'Project not found' });

    // Found under users/{myUid}/projects — it's mine, no field check
    // needed. Otherwise (an org project) only an org admin can delete it.
    if (!isPersonal && !isOrgManaged(req)) {
      return res.status(403).json({ error: 'Not authorized to delete this project' });
    }

    await projectRef.delete();
    res.json({ success: true, message: 'Project deleted' });
  } catch (err) {
    console.error('Delete project error:', err);
    res.status(500).json({ error: 'Failed to delete project' });
  }
});

// ---- VULNERABILITIES --------------------------------------------

router.get('/:projectId/vulnerabilities', verifyToken, async (req, res) => {
  try {
    const { ref: projectRef } = await findProjectRef(req, req.params.projectId);
    if (!projectRef) return res.status(404).json({ error: 'Project not found' });

    const snap = await projectRef.collection('vulnerabilities').orderBy('createdAt', 'desc').get();
    res.json({ vulnerabilities: snap.docs.map(d => ({ id: d.id, ...d.data() })) });
  } catch (err) {
    res.status(500).json({ error: 'Failed to fetch vulnerabilities' });
  }
});

router.post('/:projectId/vulnerabilities', verifyToken, async (req, res) => {
  try {
    const { ref: projectRef } = await findProjectRef(req, req.params.projectId);
    if (!projectRef) return res.status(404).json({ error: 'Project not found' });

    const { title, severity, description, recommendation } = req.body;
    const check = validateRequired(['title', 'severity', 'description'], req.body);
    if (!check.valid) return res.status(400).json({ error: check.error });

    const ref = await projectRef.collection('vulnerabilities').add({
      title:          sanitizeString(title, 200),
      severity,
      description:    sanitizeString(description, 1000),
      recommendation: sanitizeString(recommendation || '', 1000),
      isResolved:     false,
      createdAt:      FieldValue.serverTimestamp(),
    });

    res.status(201).json({ success: true, vulnId: ref.id });
  } catch (err) {
    res.status(500).json({ error: 'Failed to add vulnerability' });
  }
});

router.patch('/:projectId/vulnerabilities/:vulnId/resolve', verifyToken, async (req, res) => {
  try {
    const { ref: projectRef } = await findProjectRef(req, req.params.projectId);
    if (!projectRef) return res.status(404).json({ error: 'Project not found' });

    await projectRef.collection('vulnerabilities').doc(req.params.vulnId)
      .update({ isResolved: true, resolvedAt: FieldValue.serverTimestamp() });

    res.json({ success: true, message: 'Vulnerability marked as resolved' });
  } catch (err) {
    res.status(500).json({ error: 'Failed to resolve vulnerability' });
  }
});

// ---- VERSION HISTORY ----------------------------------------------

/**
 * GET /api/projects/:projectId/versions
 */
router.get('/:projectId/versions', verifyToken, async (req, res) => {
  try {
    const { ref: projectRef } = await findProjectRef(req, req.params.projectId);
    if (!projectRef) return res.status(404).json({ error: 'Project not found' });

    const versionsSnap = await projectRef.collection('versions').orderBy('createdAt', 'desc').get();
    const versions = versionsSnap.docs.map(d => ({ id: d.id, ...d.data() }));
    res.json({ success: true, versions });
  } catch (err) {
    console.error('Get project versions error:', err);
    res.status(500).json({ error: 'Failed to fetch versions' });
  }
});

/**
 * GET /api/projects/:projectId/versions/:versionId
 */
router.get('/:projectId/versions/:versionId', verifyToken, async (req, res) => {
  try {
    const { ref: projectRef } = await findProjectRef(req, req.params.projectId);
    if (!projectRef) return res.status(404).json({ error: 'Project not found' });

    const versionRef = projectRef.collection('versions').doc(req.params.versionId);
    const [versionDoc, phasesSnap] = await Promise.all([
      versionRef.get(),
      versionRef.collection('phases').get(),
    ]);

    if (!versionDoc.exists) return res.status(404).json({ error: 'Version not found' });

    const phases = {};
    phasesSnap.docs.forEach(d => { phases[d.id] = d.data(); });

    res.json({
      success: true,
      version: { id: versionDoc.id, ...versionDoc.data() },
      phases,
    });
  } catch (err) {
    console.error('Get version detail error:', err);
    res.status(500).json({ error: 'Failed to fetch version detail' });
  }
});

module.exports = router;