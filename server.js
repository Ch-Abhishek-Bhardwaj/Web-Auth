const express = require('express');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const bodyParser = require('body-parser');

const app = express();
const PORT = 3000;

// Secret key for JWT 
const JWT_SECRET = process.env.JWT_SECRET || 'pass@!234';


// Middleware
app.use(bodyParser.json());

// no database required
const users = [];
const findUser = (username) => {
  return users.find(user => user.username === username);
};

// JWT Middleware for protected routes
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1]; // Bearer TOKEN

  if (!token) {
    return res.status(401).json({ message: 'Access token is required' });
  }

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) {
      return res.status(403).json({ message: 'Invalid or expired token' });
    }
    req.user = user;
    next();
  });
};

//Register API
app.post('/register', async (req, res) => {
  try {
    const { username, password } = req.body;

    // Validation
    if (!username || !password) {
      return res.status(400).json({ 
        message: 'Username and password are required' 
      });
    }

    // Check if user already exists
    const existingUser = findUser(username);
    if (existingUser) {
      return res.status(409).json({ 
        message: 'User already exists' 
      });
    }

    // salt
    const saltRounds = 10;
    const hashedPassword = await bcrypt.hash(password, saltRounds);

    // Store user in memory
    const newUser = {
      id: users.length + 1,
      username,
      password: hashedPassword
    };
    users.push(newUser);

    res.status(201).json({ 
      message: 'User registered successfully',
      userId: newUser.id,
      username: newUser.username
    });

  } catch (error) {
    console.error('Registration error:', error);
    res.status(500).json({ 
      message: 'Internal server error during registration' 
    });
  }
});

//  login API
app.post('/login', async (req, res) => {
  try {
    const { username, password } = req.body;

    // Validation
    if (!username || !password) {
      return res.status(400).json({ 
        message: 'Username and password are required' 
      });
    }

    // Find user
    const user = findUser(username);
    if (!user) {
      return res.status(401).json({ 
        message: 'Invalid credentials' 
      });
    }

    // Verify password using bcrypt
    const isPasswordValid = await bcrypt.compare(password, user.password);
    if (!isPasswordValid) {
      return res.status(401).json({ 
        message: 'Invalid credentials' 
      });
    }

    // Generate JWT token
    const payload = {
      id: user.id,
      username: user.username
    };

    const token = jwt.sign(payload, JWT_SECRET, { expiresIn: '1h' });

    res.json({
      message: 'Login successful',
      token,
      user: {
        id: user.id,
        username: user.username
      }
    });

  } catch (error) {
    console.error('Login error:', error);
    res.status(500).json({ 
      message: 'Internal server error during login' 
    });
  }
});

//  protected profile route
app.get('/profile', authenticateToken, (req, res) => {
  res.json({
    message: `Welcome ${req.user.username}`,
    user: {
      id: req.user.id,
      username: req.user.username
    }
  });
});

// Additional helper routes for testing
app.get('/users', (req, res) => {
  // Return users without passwords for security
  const safeUsers = users.map(user => ({
    id: user.id,
    username: user.username
  }));
  res.json(safeUsers);
});

// Health check route
app.get('/', (req, res) => {
  res.json({
    message: 'Authentication Server is running',
    endpoints: {
      'POST /register': 'Register a new user',
      'POST /login': 'Login user and get JWT token',
      'GET /profile': 'Protected route - requires JWT token',
      'GET /users': 'List all registered users (for testing)'
    }
  });
});

// Error handling middleware
app.use((err, req, res, next) => {
  console.error(err.stack);
  res.status(500).json({ message: 'Something went wrong!' });
});

// Handle 404 routes
app.use('*', (req, res) => {
  res.status(404).json({ message: 'Route not found' });
});

// Start server
app.listen(PORT, () => {
  console.log(` Server running on http://localhost:${PORT}`);
  console.log(` Available endpoints:`);
  console.log(`   POST http://localhost:${PORT}/register`);
  console.log(`   POST http://localhost:${PORT}/login`);
  console.log(`   GET  http://localhost:${PORT}/profile (requires JWT)`);
  console.log(`   GET  http://localhost:${PORT}/users`);
});

module.exports = app;