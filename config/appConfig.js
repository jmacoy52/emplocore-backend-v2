// Central application configuration and constants
// Keep environment-driven defaults here to avoid hardcoding across the codebase.
// Purpose: any value that may differ between environments (dev/stage/prod)
// should be exposed via env vars and referenced from here. This keeps the
// rest of the codebase clean and makes auditing easier.
const DEFAULT_ALLOWED_ORIGINS = [
  'http://localhost:3000',
  'http://127.0.0.1:3000',
  'http://localhost:3001',
  'http://127.0.0.1:3001'
];

module.exports = {
  // CORS
  allowedOrigins: process.env.ALLOWED_ORIGINS
    ? process.env.ALLOWED_ORIGINS.split(',').map(s => s.trim())
    : DEFAULT_ALLOWED_ORIGINS,

  // Uploads
  uploadDir: process.env.UPLOAD_DIR || 'uploads/',
  uploadsRoutePrefix: process.env.UPLOADS_ROUTE_PREFIX || '/uploads',
  uploadFilePrefix: process.env.UPLOAD_PREFIX || 'profile-',
  maxFileSize: parseInt(process.env.MAX_FILE_SIZE, 10) || 5 * 1024 * 1024, // 5MB

  // Rate limiting defaults (can be overridden by envs or a more advanced config)
  rateLimits: {
    windowMs: parseInt(process.env.RATE_LIMIT_WINDOW_MS, 10) || 15 * 60 * 1000,
    maxRequests: parseInt(process.env.RATE_LIMIT_MAX, 10) || 500,
    authMax: parseInt(process.env.RATE_LIMIT_AUTH_MAX, 10) || 50,
    passwordResetMax: parseInt(process.env.RATE_LIMIT_PWRESET_MAX, 10) || 20
  },

  // Frontend URL helper
  frontendUrl: process.env.FRONTEND_URL || 'http://localhost:3000',

  // Role constants used across the backend
  roles: {
    SUPER_ADMIN: 'super_admin'
  }
};
