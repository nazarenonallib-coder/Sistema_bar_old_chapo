const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const User = require('../models/userModel');
const logger = require('../utils/logger');

const JWT_EXPIRES_IN = '12h';

// Se compara contra este hash cuando el usuario no existe, para que la respuesta tarde lo mismo y
// no delate qué usuarios son válidos.
const HASH_SENUELO = bcrypt.hashSync('usuario-inexistente', 10);

// shortcut: contador en memoria (por proceso, se pierde al reiniciar); pasar a una tabla si se
// corre más de una instancia.
const MAX_INTENTOS = 10;
const VENTANA_MS = 15 * 60 * 1000;
const intentos = new Map(); // ip → intentos desde el último login correcto

const login = async (req, res) => {
  const { username, password } = req.body;

  if (!username || typeof username !== 'string')
    return res.status(400).json({ error: 'El campo "username" es obligatorio.' });
  if (!password || typeof password !== 'string')
    return res.status(400).json({ error: 'El campo "password" es obligatorio.' });

  // Se cuenta antes de cualquier await: si no, una ráfaga de pedidos en paralelo pasaría entera.
  const previos = intentos.get(req.ip) || 0;
  if (previos >= MAX_INTENTOS)
    return res.status(429).json({ error: 'Demasiados intentos. Esperá 15 minutos y probá de nuevo.' });
  if (!previos) setTimeout(() => intentos.delete(req.ip), VENTANA_MS).unref();
  intentos.set(req.ip, previos + 1);

  try {
    const user = await User.getByUsername(username.trim());
    const coincide = await bcrypt.compare(password, user ? user.password_hash : HASH_SENUELO);
    if (!user || !coincide)
      return res.status(401).json({ error: 'Usuario o contraseña incorrectos.' });

    const token = jwt.sign(
      { sub: user.id, username: user.username, rol: user.rol },
      process.env.JWT_SECRET,
      { expiresIn: JWT_EXPIRES_IN }
    );

    intentos.delete(req.ip);
    res.json({ token, usuario: { id: user.id, username: user.username, rol: user.rol } });
  } catch (err) {
    logger.error(`${req.method} ${req.originalUrl} - ${err.message}`, { stack: err.stack });
    res.status(500).json({ error: 'Error interno del servidor' });
  }
};

module.exports = { login };
