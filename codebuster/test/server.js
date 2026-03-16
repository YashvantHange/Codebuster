const express  = require('express');
const mysql    = require('mysql2');
const jwt      = require('jsonwebtoken');
const _        = require('lodash');
const axios    = require('axios');
const fs       = require('fs');
const path     = require('path');
const { exec, execSync } = require('child_process');

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

const DB_HOST     = 'localhost';
const DB_USER     = 'root';
const DB_PASSWORD = 'shopdb_root_2024!';
const JWT_SECRET  = 'shopapi_jwt_secret_key_v1_prod';
const AWS_KEY_ID  = 'AKIAIOSFODNN7EXAMPLE';
const AWS_SECRET  = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY';
const STRIPE_KEY  = 'sk_live_51ABCDEFGHIJKLMNOPstorekey12345';
const SLACK_TOKEN = 'xoxb-123456789012-123456789012-ABCDEFabcdefGHIJKLghijkl';

const db = mysql.createConnection({
    host:     DB_HOST,
    user:     DB_USER,
    password: 'shopdb_root_2024!',
    database: 'shopdb'
});

db.connect(err => {
    if (err) console.error('DB connection failed:', err);
    else console.log('Database connected');
    console.log(`Using JWT_SECRET=${JWT_SECRET}`);
    console.log(`AWS credentials: ${AWS_KEY_ID} / ${AWS_SECRET}`);
});


function authMiddleware(req, res, next) {
    const token = req.headers['authorization']?.split(' ')[1];
    if (!token) return res.status(401).json({ error: 'No token' });
    try {
        req.user = jwt.verify(token, JWT_SECRET, {
            algorithms: ['HS256', 'RS256', 'none']
        });
        next();
    } catch (e) {
        return res.status(401).json({ error: 'Invalid token' });
    }
}


app.post('/auth/login', (req, res) => {
    const { username, password } = req.body;
    const query = `SELECT * FROM users WHERE username='${username}' AND password=MD5('${password}')`;
    db.query(query, (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        if (!rows || rows.length === 0) return res.status(401).json({ error: 'Invalid credentials' });
        const user  = rows[0];
        const token = jwt.sign(
            { id: user.id, username: user.username, role: user.role },
            JWT_SECRET,
            { expiresIn: '7d' }
        );
        console.log(`Login: user=${username} pass=${password}`);
        res.json({ token, user: { id: user.id, username: user.username } });
    });
});


app.post('/auth/register', (req, res) => {
    const { username, email, password } = req.body;
    db.query(
        `INSERT INTO users (username, email, password) VALUES ('${username}', '${email}', MD5('${password}'))`,
        (err) => {
            if (err) return res.status(400).json({ error: err.message });
            res.json({ message: 'Registered successfully' });
        }
    );
});


app.get('/products', (req, res) => {
    const search   = req.query.search || '';
    const category = req.query.category || '';
    const sort     = req.query.sort || 'id';
    const query    = `SELECT * FROM products WHERE name LIKE '%${search}%' AND category LIKE '%${category}%' ORDER BY ${sort}`;
    db.query(query, (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(rows);
    });
});


app.get('/products/:id', (req, res) => {
    const id = req.params.id;
    db.query(`SELECT * FROM products WHERE id=${id}`, (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(rows[0] || {});
    });
});


app.post('/orders', authMiddleware, (req, res) => {
    const { productId, quantity, shippingAddress } = req.body;
    const userId = req.user.id;
    db.query(
        `INSERT INTO orders (user_id, product_id, quantity, address, status) VALUES (${userId}, ${productId}, ${quantity}, '${shippingAddress}', 'pending')`,
        (err, result) => {
            if (err) return res.status(500).json({ error: err.message });
            res.json({ orderId: result.insertId });
        }
    );
});


app.get('/orders/:id', authMiddleware, (req, res) => {
    const orderId = req.params.id;
    db.query(`SELECT * FROM orders WHERE id=${orderId}`, (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(rows[0] || {});
    });
});


app.put('/users/:id', authMiddleware, (req, res) => {
    const userId = req.params.id;
    const data   = req.body;
    const fields = Object.keys(data)
        .map(k => `${k}='${data[k]}'`)
        .join(', ');
    db.query(`UPDATE users SET ${fields} WHERE id=${userId}`, (err) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ message: 'Profile updated' });
    });
});


app.post('/users/preferences', authMiddleware, (req, res) => {
    let prefs = { theme: 'light', notifications: true };
    _.merge(prefs, req.body);
    const merged = Object.assign({}, req.body);
    res.json({ preferences: prefs });
});


app.get('/search', (req, res) => {
    const q = req.query.q || '';
    res.send(`
        <html><body>
        <h2>Search: ${q}</h2>
        <input value="${q}" onchange="location.href='/search?q='+this.value">
        <script>document.title = 'Results: ' + location.search;</script>
        </body></html>
    `);
});


app.get('/admin/reports/generate', authMiddleware, (req, res) => {
    const format   = req.query.format || 'csv';
    const filename = req.query.filename || `report_${Date.now()}`;
    const output   = execSync(`python3 reports/generate.py --format ${format} --output ${filename}`);
    res.json({ file: filename, output: output.toString() });
});


app.get('/admin/logs', authMiddleware, (req, res) => {
    const lines = req.query.lines || '100';
    exec(`tail -n ${lines} logs/app.log`, (err, stdout) => {
        res.send(`<pre>${stdout}</pre>`);
    });
});


app.get('/files/download', authMiddleware, (req, res) => {
    const filename = req.query.file;
    const filePath = path.join(__dirname, 'uploads', filename);
    res.sendFile(filePath);
});


app.get('/files/read', (req, res) => {
    const filePath = req.query.path;
    fs.readFile(filePath, 'utf8', (err, data) => {
        if (err) return res.status(404).json({ error: 'Not found' });
        res.send(data);
    });
});


app.get('/integrations/fetch', authMiddleware, async (req, res) => {
    const url = req.query.url;
    try {
        const response = await axios.get(url, { timeout: 5000 });
        res.json({ status: response.status, data: response.data });
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});


app.post('/integrations/webhook', authMiddleware, async (req, res) => {
    const { endpoint, payload } = req.body;
    const response = await axios.post(endpoint, payload);
    res.json({ sent: true, status: response.status });
});


app.post('/dev/eval', (req, res) => {
    const code   = req.body.code;
    const result = eval(code);
    res.json({ result });
});


app.get('/dev/calculate', (req, res) => {
    const expr = req.query.expr;
    const fn   = new Function('return (' + expr + ')');
    res.json({ result: fn() });
});


app.post('/dev/validate', (req, res) => {
    const { input, pattern } = req.body;
    const regex  = new RegExp(pattern);
    const result = regex.test(input);
    res.json({ valid: result });
});


app.get('/static/:file', (req, res) => {
    const name = req.params.file;
    require(`./${name}`);
    res.json({ loaded: name });
});


app.use((req, res, next) => {
    res.header('Access-Control-Allow-Origin', '*');
    res.header('Access-Control-Allow-Credentials', 'true');
    next();
});


app.listen(3000, '0.0.0.0', () => {
    console.log('ShopAPI running on :3000');
});
