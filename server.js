const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const dotenv = require('dotenv');
const bcrypt = require('bcryptjs');
const db = require('./config/db');
const NotificationModel = require('./models/notificationModel');
const { generateOrganizationId } = require('./utils/tenant');
// Application-wide configuration and constants
const appConfig = require('./config/appConfig');
const hrRoutes = require('./routes/hrRoute');
const userRoutes = require('./routes/userRoute');
const adminRoutes = require('./routes/adminRoute');
const notificationRoutes = require('./routes/notificationRoute');
const errorHandler = require('./middleware/errorHandler');

dotenv.config();

const app = express();
const PORT = process.env.PORT || 5000;

// Security middleware - CSP disabled for development
app.use(helmet({
  contentSecurityPolicy: false, // Disabled for development to allow profile pictures
}));

// CORS middleware
app.use(cors({
  origin: function (origin, callback) {
    // Allow requests with no origin (like mobile apps or curl requests)
    if (!origin) return callback(null, true);
    
    // Allow frontend origin
    // Load trusted origins from central config so frontend hosts can be changed
    // via environment variables instead of editing server code.
    const allowedOrigins = appConfig.allowedOrigins;
    
    // If the incoming origin matches our allowlist, continue. Otherwise reject.
    // This prevents arbitrary websites from calling our API in-browser.
    if (allowedOrigins.indexOf(origin) !== -1) {
      callback(null, true);
    } else {
      callback(new Error('Not allowed by CORS'));
    }
  },
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization', 'X-Requested-With']
}));

// Rate limiting - Commented out for development

/*
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 500, // limit each IP to 500 requests per windowMs
  message: { error: 'Too many requests from this IP, please try again later.' },
  standardHeaders: true,
  legacyHeaders: false,
});

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 50, // limit each IP to 50 auth attempts per windowMs
  message: { error: 'Too many authentication attempts. Please try again later.' },
  standardHeaders: true,
  legacyHeaders: false,
});

const passwordResetLimiter = rateLimit({
  windowMs: 60 * 60 * 1000, // 1 hour
  max: 20, // limit each IP to 20 password reset requests per hour
  message: { error: 'Too many password reset requests. Please try again later.' },
  standardHeaders: true,
  legacyHeaders: false,
});

app.use(limiter);
app.use('/api/users/login', authLimiter);
app.use('/api/users/forgot-password', passwordResetLimiter);
*/
const path = require('path');

// File upload middleware is centralized in config/uploads.js
// Import `upload` in routes that need it: require('../config/uploads').upload

app.use(express.json());

// Serve static files from uploads directory with CORS headers
// We expose uploaded assets at the configured `uploadsRoutePrefix` so the URL
// can be changed centrally. When serving static assets we also need to set
// permissive CORS headers for legitimate frontends and handle preflight.
app.use(appConfig.uploadsRoutePrefix, (req, res, next) => {
  const origin = req.headers.origin;
  // Allow specific origins from configuration
  const allowedOrigins = appConfig.allowedOrigins;
  
  if (allowedOrigins.includes(origin) || !origin) {
    res.header('Access-Control-Allow-Origin', origin || '*');
  }
  
  res.header('Access-Control-Allow-Methods', 'GET, OPTIONS');
  res.header('Access-Control-Allow-Headers', 'Origin, X-Requested-With, Content-Type, Accept, Authorization');
  res.header('Access-Control-Allow-Credentials', 'true');
  res.header('Cross-Origin-Resource-Policy', 'cross-origin');
  
  // Handle preflight requests quickly to reduce latency on CORS checks.
  if (req.method === 'OPTIONS') {
    res.sendStatus(200);
    return;
  }
  
  next();
}, express.static(appConfig.uploadDir));

// Use the route
app.use('/api', hrRoutes);
app.use('/api/users', userRoutes);
app.use('/api/admin', adminRoutes);
app.use('/api/notifications', notificationRoutes);

// System status endpoint
app.get('/api/system/status', (req, res) => {
  // Check if there are any users in the system
  const query = 'SELECT COUNT(*) as userCount FROM users';
  
  db.query(query, (err, results) => {
    if (err) {
      console.error('Error checking system status:', err);
      return res.status(500).json({ 
        error: 'Failed to check system status',
        isInitialized: false 
      });
    }
    
    const userCount = results[0].userCount;
    const isInitialized = userCount > 0;
    
    res.json({
      isInitialized,
      isFirstSetup: !isInitialized,
      userCount,
      message: isInitialized 
        ? 'System is initialized' 
        : 'System needs initialization'
    });
  });
});

// System initialization endpoint
app.post('/api/system/initialize', async (req, res) => {
  try {
    const { superAdmin, companyName } = req.body;
    
    // Validate input
    if (!superAdmin || !companyName) {
      return res.status(400).json({
        error: 'Missing required fields: superAdmin, companyName'
      });
    }

    if (!superAdmin.email || !superAdmin.password) {
      return res.status(400).json({
        error: 'Super admin email and password are required'
      });
    }
    
    // Check if system is already initialized
    const checkQuery = 'SELECT COUNT(*) as userCount FROM users';
    db.query(checkQuery, async (err, results) => {
      if (err) {
        console.error('Error checking system status:', err);
        return res.status(500).json({ error: 'Failed to check system status' });
      }
      
      if (results[0].userCount > 0) {
        return res.status(400).json({
          error: 'System is already initialized'
        });
      }
      
      const hashedPassword = await bcrypt.hash(superAdmin.password, 10);
      const username = superAdmin.username || superAdmin.email.split('@')[0];
      const organization_id = generateOrganizationId();
      const role = appConfig.roles.SUPER_ADMIN;

      // Start transaction
      db.beginTransaction((err) => {
        if (err) {
          console.error('Error starting transaction:', err);
          return res.status(500).json({ error: 'Failed to initialize system' });
        }
        
        // Insert Super Admin (role provided via parameter to avoid hardcoding)
        const superAdminQuery = `
          INSERT INTO users (organization_id, username, email, password, role, created_at, updated_at) 
          VALUES (?, ?, ?, ?, ?, NOW(), NOW())
        `;
        
        db.query(superAdminQuery, [organization_id, username, superAdmin.email, hashedPassword, role], (err, result) => {
          if (err) {
            return db.rollback(() => {
              console.error('Error creating super admin:', err);
              res.status(500).json({ error: 'Failed to create super admin account' });
            });
          }

          // Commit transaction
          db.commit((err) => {
            if (err) {
              return db.rollback(() => {
                console.error('Error committing transaction:', err);
                res.status(500).json({ error: 'Failed to initialize system' });
              });
            }
            
            res.json({
              success: true,
              message: 'System initialized successfully',
              companyName,
              superAdmin: {
                id: result.insertId,
                organization_id,
                username,
                email: superAdmin.email,
                role
              }
            });

            NotificationModel.createSystemNotification({
              organization_id: organization_id,
              type: 'success',
              title: 'Tenant initialized',
              message: `${companyName} is ready. You can now create admin, HR, and employee accounts.`,
              icon: 'Shield',
              color: 'text-emerald-500'
            }, () => {});
          });
        });
      });
    });
  } catch (error) {
    console.error('System initialization error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Home test route
app.get('/', (req, res) => {
  res.send('Employee Management System Backend is running...');
});

// Error handling middleware (must be last)
app.use(errorHandler);

app.listen(PORT, () => {
  console.log(`Server is running on ${PORT}`);
});
