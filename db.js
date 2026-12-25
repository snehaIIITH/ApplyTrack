
require("dotenv").config();

const { Pool } = require("pg");

const pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: {
        rejectUnauthorized: false
    },
    max: 10,
    idleTimeoutMillis: 30000,
    connectionTimeoutMillis: 10000
});

async function initializeDatabase() {
    try {
        await pool.query(`
            CREATE TABLE IF NOT EXISTS users (
                id SERIAL PRIMARY KEY,
                name VARCHAR(100) NOT NULL,
                email VARCHAR(255) NOT NULL UNIQUE,
                password TEXT NOT NULL
            )
        `);

        await pool.query(`
            CREATE TABLE IF NOT EXISTS applications (
                id SERIAL PRIMARY KEY,
                company TEXT NOT NULL,
                role TEXT NOT NULL,
                deadline TEXT DEFAULT '',
                status TEXT DEFAULT 'Applied',
                user_id INTEGER REFERENCES users(id) ON DELETE CASCADE
            )
        `);

        console.log("Users table: ready");
        console.log("Applications table: ready");
        console.log("Neon database initialized successfully!");

    } catch (error) {
        console.error("Database initialization failed:", error.message);
        process.exitCode = 1;

    } finally {
        await pool.end();
    }
}

if (require.main === module) {
    initializeDatabase();
}

module.exports = pool;
