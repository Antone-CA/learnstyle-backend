const express = require('express');
const cors = require('cors');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const morgan = require('morgan'); // Logging
const swaggerUi = require('swagger-ui-express');
const swaggerJsdoc = require('swagger-jsdoc');
require('dotenv').config();

const app = express();

// --- MIDDLEWARE ---
app.use(cors());
app.use(express.json());
app.use(morgan('dev')); 


const pool = new Pool({
    user: process.env.DB_USER,
    host: process.env.DB_HOST,
    database: process.env.DB_NAME,
    password: process.env.DB_PASSWORD,
    port: process.env.DB_PORT,
});

const swaggerOptions = {
    definition: {
        openapi: '3.0.0',
        info: {
            title: 'LearnStyle AI API',
            version: '1.0.0',
            description: 'Backend API for VARK Learning Style System',
        },
        servers: [{ url: 'http://localhost:5000' }],
    },
    apis: ['./index.js'], 
};
const swaggerDocs = swaggerJsdoc(swaggerOptions);
app.use('/api-docs', swaggerUi.serve, swaggerUi.setup(swaggerDocs));

const verifyToken = (req, res, next) => {
    const authHeader = req.header("Authorization");
    if (!authHeader) return res.status(401).json({ error: "Access Denied. No token provided." });

    try {
        const token = authHeader.split(" ")[1];
        const verified = jwt.verify(token, process.env.JWT_SECRET);
        req.user = verified;
        next();
    } catch (err) {
        res.status(400).json({ error: "Invalid Token" });
    }
};


app.get('/api/v1', (req, res) => {
    res.json({ message: "LearnStyle AI API is active" });
});

/**
 * @swagger
 * /api/v1/auth/signup:
 * post:
 * summary: Register a new student
 * tags: [Auth]
 * requestBody:
 * required: true
 * content:
 * application/json:
 * schema:
 * type: object
 * properties:
 * full_name:
 * type: string
 * email:
 * type: string
 * password:
 * type: string
 * responses:
 * 201:
 * description: Student created successfully
 * 500:
 * description: Server error
 */

app.post('/api/v1/auth/signup', async (req, res) => {
    try {
        const { full_name, email, password } = req.body;
        const salt = await bcrypt.genSalt(10);
        const hashedPassword = await bcrypt.hash(password, salt);
        const newUser = await pool.query(
            "INSERT INTO students (full_name, email, password_hash) VALUES ($1, $2, $3) RETURNING id, full_name, email",
            [full_name, email, hashedPassword]
        );
        res.status(201).json(newUser.rows[0]);
    } catch (err) {
        res.status(500).json({ error: "Email already exists" });
    }
});

/**
 * @swagger
 * /api/v1/auth/login:
 * post:
 * summary: Login for students
 * tags: [Auth]
 * requestBody:
 * required: true
 * content:
 * application/json:
 * schema:
 * type: object
 * properties:
 * email:
 * type: string
 * password:
 * type: string
 * responses:
 * 200:
 * description: Login successful, returns JWT
 * 401:
 * description: Invalid credentials
 */

app.post('/api/v1/auth/login', async (req, res) => {
    try {
        const { email, password } = req.body;
        const user = await pool.query("SELECT * FROM students WHERE email = $1", [email]);
        if (user.rows.length === 0) return res.status(401).json({ error: "Invalid Credentials" });
        const validPassword = await bcrypt.compare(password, user.rows[0].password_hash);
        if (!validPassword) return res.status(401).json({ error: "Invalid Credentials" });
        const token = jwt.sign({ id: user.rows[0].id }, process.env.JWT_SECRET, { expiresIn: "1h" });
        res.json({ token });
    } catch (err) {
        res.status(500).json({ error: "Server error" });
    }
});

app.get('/api/v1/students', verifyToken, async (req, res) => {
    try {
        const page = parseInt(req.query.page) || 1;
        const limit = 5;
        const offset = (page - 1) * limit;
        const list = await pool.query("SELECT id, full_name, email FROM students LIMIT $1 OFFSET $2", [limit, offset]);
        res.json({ page, data: list.rows });
    } catch (err) {
        res.status(500).json({ error: "Server error" });
    }
});

app.put('/api/v1/profile', verifyToken, async (req, res) => {
    try {
        const { full_name } = req.body;
        const updated = await pool.query(
            "UPDATE students SET full_name = $1 WHERE id = $2 RETURNING id, full_name, email",
            [full_name, req.user.id]
        );
        res.json({ message: "Profile updated!", user: updated.rows[0] });
    } catch (err) {
        res.status(500).json({ error: "Update failed" });
    }
});


app.delete('/api/v1/profile', verifyToken, async (req, res) => {
    try {
        await pool.query("DELETE FROM students WHERE id = $1", [req.user.id]);
        res.json({ message: "Account deleted successfully" });
    } catch (err) {
        res.status(500).json({ error: "Delete failed" });
    }
});

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
    console.log(`✅ Server: http://localhost:${PORT}`);
    console.log(`📖 Docs: http://localhost:${PORT}/api-docs`);
});