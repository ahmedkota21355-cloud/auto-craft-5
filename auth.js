const jwt = require('jsonwebtoken');

const JWT_SECRET = process.env.JWT_SECRET || 'autocraft_super_secret_jwt_key_2026';

function authenticateToken(req, res, next) {
  // Read token from cookies or Authorization header
  let token = req.cookies ? req.cookies.token : null;

  if (!token) {
    const authHeader = req.headers['authorization'];
    if (authHeader && authHeader.startsWith('Bearer ')) {
      token = authHeader.substring(7);
    }
  }

  if (!token) {
    return res.status(401).json({ error: 'Access denied. No token provided.', code: 'UNAUTHORIZED' });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    next();
  } catch (err) {
    res.clearCookie('token');
    return res.status(403).json({ error: 'Invalid or expired token.', code: 'INVALID_TOKEN' });
  }
}

function requireAdmin(req, res, next) {
  authenticateToken(req, res, () => {
    if (req.user && req.user.role === 'admin') {
      next();
    } else {
      return res.status(403).json({ error: 'Access forbidden. Administrator access required.', code: 'FORBIDDEN' });
    }
  });
}

module.exports = {
  authenticateToken,
  requireAdmin,
  JWT_SECRET
};
