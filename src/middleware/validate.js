// ============================================================
// FortifyLens — Input Validation Helpers
// ============================================================

function validateRequired(fields, body) {
  const missing = fields.filter(f => !body[f] && body[f] !== false);
  if (missing.length > 0) {
    return { valid: false, error: `Missing required fields: ${missing.join(', ')}` };
  }
  return { valid: true };
}

function validateEmail(email) {
  const re = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  return re.test(String(email).toLowerCase());
}

function validateProjectDomain(domain) {
  const allowed = ['web-application', 'mobile-app', 'api-service', 'cloud-infrastructure', 'iot', 'desktop-app', 'other'];
  return allowed.includes(domain);
}

function validateProjectPhase(phase) {
  return ['requirement', 'design', 'development'].includes(phase);
}

function validateSeverity(severity) {
  return ['Critical', 'High', 'Medium', 'Low'].includes(severity);
}

function sanitizeString(str, maxLen = 500) {
  if (typeof str !== 'string') return '';
  return str.trim().slice(0, maxLen);
}

module.exports = {
  validateRequired,
  validateEmail,
  validateProjectDomain,
  validateProjectPhase,
  validateSeverity,
  sanitizeString,
};
