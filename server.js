
require("dotenv").config();

const express = require("express");
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const cookieParser = require("cookie-parser");

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET;

if (!JWT_SECRET) {
    throw new Error("JWT_SECRET is missing from .env");
}

const db = new Database("applications.db");

app.use(express.json());
app.use(cookieParser());

// Create users table
db.exec(`
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        email TEXT NOT NULL UNIQUE,
        password TEXT NOT NULL
    )
`);

// Migrate existing applications table safely
const columns = db.prepare(
    "PRAGMA table_info(applications)"
).all();

const hasUserId = columns.some(column => column.name === "user_id");

if (!hasUserId) {
    db.exec(`
        ALTER TABLE applications
        ADD COLUMN user_id INTEGER REFERENCES users(id)
    `);
}

// Generate login token
function createToken(user) {
    return jwt.sign(
        {
            id: user.id,
            email: user.email
        },
        JWT_SECRET,
        { expiresIn: "1d" }
    );
}

// Authentication middleware
function authenticate(req, res, next) {
    const token = req.cookies.token;

    if (!token) {
        return res.status(401).json({
            error: "Please log in first"
        });
    }

    try {
        const decoded = jwt.verify(token, JWT_SECRET);
        req.user = decoded;
        next();
    } catch (error) {
        return res.status(401).json({
            error: "Invalid or expired login session"
        });
    }
}

// Register API
app.post("/api/register", (req, res) => {
    const { name, email, password } = req.body;

    if (!name || !email || !password) {
        return res.status(400).json({
            error: "All fields are required"
        });
    }

    const cleanName = name.trim();
    const cleanEmail = email.trim().toLowerCase();

    if (cleanName.length > 100) {
        return res.status(400).json({
            error: "Name is too long"
        });
    }

    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
        return res.status(400).json({
            error: "Enter a valid email address"
        });
    }

    if (password.length < 8) {
        return res.status(400).json({
            error: "Password must contain at least 8 characters"
        });
    }

    try {
        const hashedPassword = bcrypt.hashSync(password, 12);

        const createUser = db.transaction(() => {
            const result = db.prepare(`
                INSERT INTO users (name, email, password)
                VALUES (?, ?, ?)
            `).run(cleanName, cleanEmail, hashedPassword);

            // Assign existing unowned applications
            // to the first registered user.
            const userCount = db.prepare(
                "SELECT COUNT(*) AS count FROM users"
            ).get().count;

            if (userCount === 1) {
                db.prepare(`
                    UPDATE applications
                    SET user_id = ?
                    WHERE user_id IS NULL
                `).run(result.lastInsertRowid);
            }

            return result.lastInsertRowid;
        });

        const userId = createUser();

        const user = {
            id: userId,
            name: cleanName,
            email: cleanEmail
        };

        const token = createToken(user);

        res.cookie("token", token, {
            httpOnly: true,
            sameSite: "lax",
            secure: process.env.NODE_ENV === "production",
            maxAge: 24 * 60 * 60 * 1000
        });

        res.status(201).json({
            message: "Account created successfully",
            user
        });

    } catch (error) {
        if (error.code === "SQLITE_CONSTRAINT_UNIQUE") {
            return res.status(409).json({
                error: "Email already registered"
            });
        }

        console.error(error);

        res.status(500).json({
            error: "Registration failed"
        });
    }
});

// Login API
app.post("/api/login", (req, res) => {
    const { email, password } = req.body;

    if (!email || !password) {
        return res.status(400).json({
            error: "Email and password are required"
        });
    }

    const user = db.prepare(
        "SELECT * FROM users WHERE email = ?"
    ).get(email.trim().toLowerCase());

    if (!user || !bcrypt.compareSync(password, user.password)) {
        return res.status(401).json({
            error: "Incorrect email or password"
        });
    }

    const token = createToken(user);

    res.cookie("token", token, {
        httpOnly: true,
        sameSite: "lax",
        secure: process.env.NODE_ENV === "production",
        maxAge: 24 * 60 * 60 * 1000
    });

    res.json({
        message: "Login successful",
        user: {
            id: user.id,
            name: user.name,
            email: user.email
        }
    });
});

// Get current logged-in user
app.get("/api/me", authenticate, (req, res) => {
    const user = db.prepare(`
        SELECT id, name, email FROM users WHERE id = ?
    `).get(req.user.id);

    if (!user) {
        return res.status(401).json({
            error: "User not found"
        });
    }

    res.json(user);
});

// Logout API
app.post("/api/logout", (req, res) => {
    res.clearCookie("token", {
        httpOnly: true,
        sameSite: "lax",
        secure: process.env.NODE_ENV === "production"
    });

    res.json({
        message: "Logged out successfully"
    });
});

// Get applications belonging to logged-in user
app.get("/api/applications", authenticate, (req, res) => {
    const applications = db.prepare(`
        SELECT * FROM applications
        WHERE user_id = ?
        ORDER BY id DESC
    `).all(req.user.id);

    res.json(applications);
});

// Add application
app.post("/api/applications", authenticate, (req, res) => {
    const { company, role, deadline, status } = req.body;

    const validStatuses = [
        "Applied", "Interview", "Selected", "Rejected"
    ];

    if (!company || !role) {
        return res.status(400).json({
            error: "Company and role are required"
        });
    }

    if (status && !validStatuses.includes(status)) {
        return res.status(400).json({
            error: "Invalid status"
        });
    }

    const result = db.prepare(`
        INSERT INTO applications
        (company, role, deadline, status, user_id)
        VALUES (?, ?, ?, ?, ?)
    `).run(
        company.trim(),
        role.trim(),
        deadline || "",
        status || "Applied",
        req.user.id
    );

    const application = db.prepare(`
        SELECT * FROM applications WHERE id = ?
    `).get(result.lastInsertRowid);

    res.status(201).json(application);
});

// Update application status
app.patch("/api/applications/:id", authenticate, (req, res) => {
    const { status } = req.body;

    const validStatuses = [
        "Applied", "Interview", "Selected", "Rejected"
    ];

    if (!validStatuses.includes(status)) {
        return res.status(400).json({
            error: "Invalid status"
        });
    }

    const result = db.prepare(`
        UPDATE applications
        SET status = ?
        WHERE id = ? AND user_id = ?
    `).run(status, req.params.id, req.user.id);

    if (result.changes === 0) {
        return res.status(404).json({
            error: "Application not found"
        });
    }

    res.json({
        message: "Status updated successfully"
    });
});

// Edit application details
app.put("/api/applications/:id", authenticate, (req, res) => {
    const { company, role, deadline, status } = req.body;

    const validStatuses = [
        "Applied", "Interview", "Selected", "Rejected"
    ];

    if (!company || !company.trim() || !role || !role.trim()) {
        return res.status(400).json({
            error: "Company and role are required"
        });
    }

    if (!validStatuses.includes(status)) {
        return res.status(400).json({
            error: "Invalid status"
        });
    }

    const result = db.prepare(`
        UPDATE applications
        SET company = ?, role = ?, deadline = ?, status = ?
        WHERE id = ? AND user_id = ?
    `).run(
        company.trim(),
        role.trim(),
        deadline || "",
        status,
        req.params.id,
        req.user.id
    );

    if (result.changes === 0) {
        return res.status(404).json({
            error: "Application not found"
        });
    }

    res.json({
        message: "Application updated successfully"
    });
});

// Delete application
app.delete("/api/applications/:id", authenticate, (req, res) => {
    const result = db.prepare(`
        DELETE FROM applications
        WHERE id = ? AND user_id = ?
    `).run(req.params.id, req.user.id);

    if (result.changes === 0) {
        return res.status(404).json({
            error: "Application not found"
        });
    }

    res.json({
        message: "Application deleted successfully"
    });
});

// Serve frontend
app.use(express.static(__dirname));

app.listen(PORT, () => {
    console.log(`ApplyTrack running at http://localhost:${PORT}`);
});
