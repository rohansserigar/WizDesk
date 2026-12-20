class PlanningInputError extends Error {}

function label(value) {
  if (value == null) return null;
  if (typeof value !== 'string' || value.trim().length > 80) {
    throw new PlanningInputError('Categories, roles and task types must be at most 80 characters.');
  }
  return value.trim() || null;
}

function skills(value) {
  if (value == null) return [];
  if (!Array.isArray(value) || value.length > 20 || value.some(item => typeof item !== 'string' || item.trim().length > 60)) {
    throw new PlanningInputError('Enter up to 20 skills of at most 60 characters each.');
  }
  const unique = new Map();
  for (const skill of value.map(item => item.trim()).filter(Boolean)) {
    if (!unique.has(skill.toLowerCase())) unique.set(skill.toLowerCase(), skill);
  }
  return [...unique.values()];
}

module.exports = { label, skills, PlanningInputError };
