const logger = require('../utils/logger');

// Red de seguridad: los controladores ya capturan sus propios errores, pero cualquier excepción
// sincrónica en un middleware, o un error pasado explícitamente con next(err), termina acá en vez
// de tumbar el proceso sin dejar rastro.
const errorHandler = (err, req, res, next) => {
  logger.error(`${req.method} ${req.originalUrl} - ${err.message}`, { stack: err.stack });

  if (res.headersSent) return next(err);
  // El detalle queda solo en el log. Los 4xx de express.json() (JSON roto, cuerpo gigante) se respetan.
  const status = err.status >= 400 && err.status < 500 ? err.status : 500;
  res.status(status).json({ error: status === 500 ? 'Error interno del servidor' : 'Solicitud inválida.' });
};

module.exports = errorHandler;
