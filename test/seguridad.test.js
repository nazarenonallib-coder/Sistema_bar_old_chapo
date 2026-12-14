const test = require('node:test');
const assert = require('node:assert');
const mysql = require('mysql2');
const bcrypt = require('bcryptjs');
const User = require('../src/models/userModel');
const { login } = require('../src/controllers/authController');
const { csvCell } = require('../src/services/reporteService');

process.env.JWT_SECRET = 'x'.repeat(64);

const intentar = async (ip, password) => {
  const res = { statusCode: 200, status(c) { this.statusCode = c; return this; }, json() {} };
  await login({ ip, body: { username: 'admin', password } }, res);
  return res.statusCode;
};

test('login: bloquea tras 10 fallos, también en paralelo, y un acierto reinicia la cuenta', async () => {
  const hash = bcrypt.hashSync('correcta', 4);
  User.getByUsername = async () => ({ id: 1, username: 'admin', rol: 'admin', password_hash: hash });

  const rafaga = await Promise.all(Array.from({ length: 30 }, () => intentar('1.1.1.1', 'mala')));
  assert.strictEqual(rafaga.filter((c) => c === 401).length, 10);
  assert.strictEqual(rafaga.filter((c) => c === 429).length, 20);
  assert.strictEqual(await intentar('1.1.1.1', 'correcta'), 429);

  for (let i = 0; i < 9; i++) await intentar('2.2.2.2', 'mala');
  assert.strictEqual(await intentar('2.2.2.2', 'correcta'), 200);
  assert.strictEqual(await intentar('2.2.2.2', 'mala'), 401);
});

test('csv: neutraliza fórmulas sin romper números negativos', () => {
  assert.strictEqual(csvCell('=1+1'), "'=1+1");
  assert.strictEqual(csvCell('@SUM(A1)'), "'@SUM(A1)");
  assert.strictEqual(csvCell('-12.50'), '-12.50');
  assert.strictEqual(csvCell('Café'), 'Café');
});

test('db: un objeto no se expande a SQL', () => {
  const pool = require('../src/config/db');
  assert.strictEqual(pool.pool.config.connectionConfig.stringifyObjects, true);
  const sql = mysql.format('SET a = ?', [{ b: 1 }], pool.pool.config.connectionConfig.stringifyObjects);
  assert.strictEqual(sql, "SET a = '[object Object]'");
});
