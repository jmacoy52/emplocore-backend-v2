const multer = require('multer');
const path = require('path');
const appConfig = require('./appConfig');

// Centralized multer configuration to avoid duplication across routes and server
// We intentionally avoid using the original filename to prevent path
// traversal or leaking sensitive information. The generated filename uses a
// timestamp + random suffix, plus the original extension for client usage.
const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    cb(null, appConfig.uploadDir);
  },
  filename: (req, file, cb) => {
    const uniqueSuffix = Date.now() + '-' + Math.round(Math.random() * 1E9);
    // e.g. profile-1616161616-123456789.png
    cb(null, appConfig.uploadFilePrefix + uniqueSuffix + path.extname(file.originalname));
  }
});

const upload = multer({
  storage,
  limits: {
    fileSize: appConfig.maxFileSize
  },
  fileFilter: (req, file, cb) => {
    // Basic validation by mime type and extension to reduce risk of
    // accepting non-image files. This is not a replacement for scanning
    // uploaded content on the storage layer for production workloads.
    const allowedTypes = /jpeg|jpg|png|gif/;
    const extname = allowedTypes.test(path.extname(file.originalname).toLowerCase());
    const mimetype = allowedTypes.test(file.mimetype);
    if (mimetype && extname) {
      return cb(null, true);
    }
    cb(new Error('Only image files are allowed (jpeg, jpg, png, gif)'));
  }
});

module.exports = { upload };
