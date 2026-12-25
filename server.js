
require("dotenv").config();

const express = require("express");
const db = require("./db");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const cookieParser = require("cookie-parser");

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET;

if (!JWT_SECRET) {
    throw new Error("JWT_SECRET is missing from .env");
}

app.use(express.json());
app.use(cookieParser());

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
        req.user = jwt.verify(token, JWT_SECRET);
        next();
    } catch (error) {
        return res.status(401).json({
            error: "Invalid or expired login session"
        });
    }
}

// Handle async route errors
const asyncHandler = (fn) => (req, res, next) => {
    Promise.resolve(fn(req, res, next)).catch(next);
};

// Register API
app.post("/api/register", asyncHandler(async (req, res) => {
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

    const hashedPassword = bcrypt.hashSync(password, 12);

    const client = await db.connect();

    try {
        await client.query("BEGIN");

        const result = await client.query(`
            INSERT INTO users (name, email, password)
            VALUES ($1, $2, $3)
            RETURNING id, name, email
        `, [cleanName, cleanEmail, hashedPassword]);

        const user = result.rows[0];

        // Assign existing unowned applications
        // to the first registered user.
        const userCount = await client.query(
            "SELECT COUNT(*) FROM users"
        );

        if (Number(userCount.rows[0].count) === 1) {
            await client.query(`
                UPDATE applications
                SET user_id = $1
                WHERE user_id IS NULL
            `, [user.id]);
        }

        await client.query("COMMIT");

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
        await client.query("ROLLBACK");

        if (error.code === "23505") {
            return res.status(409).json({
                error: "Email already registered"
            });
        }

        throw error;

    } finally {
        client.release();
    }
}));

// Login API
app.post("/api/login", asyncHandler(async (req, res) => {
    const { email, password } = req.body;

    if (!email || !password) {
        return res.status(400).json({
            error: "Email and password are required"
        });
    }

    const result = await db.query(
        "SELECT * FROM users WHERE email = $1",
        [email.trim().toLowerCase()]
    );

    const user = result.rows[0];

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
}));

// Get current logged-in user
app.get("/api/me", authenticate, asyncHandler(async (req, res) => {
    const result = await db.query(`
        SELECT id, name, email
        FROM users
        WHERE id = $1
    `, [req.user.id]);

    const user = result.rows[0];

    if (!user) {
        return res.status(401).json({
            error: "User not found"
        });
    }

    res.json(user);
}));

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
app.get("/api/applications", authenticate, asyncHandler(async (req, res) => {
    const result = await db.query(`
        SELECT *
        FROM applications
        WHERE user_id = $1
        ORDER BY id DESC
    `, [req.user.id]);

    res.json(result.rows);
}));

// Add application
app.post("/api/applications", authenticate, asyncHandler(async (req, res) => {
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

    const result = await db.query(`
        INSERT INTO applications
        (company, role, deadline, status, user_id)
        VALUES ($1, $2, $3, $4, $5)
        RETURNING *
    `, [
        company.trim(),
        role.trim(),
        deadline || "",
        status || "Applied",
        req.user.id
    ]);

    res.status(201).json(result.rows[0]);
}));

// Update application status
app.patch("/api/applications/:id", authenticate, asyncHandler(async (req, res) => {
    const { status } = req.body;

    const validStatuses = [
        "Applied", "Interview", "Selected", "Rejected"
    ];

    if (!validStatuses.includes(status)) {
        return res.status(400).json({
            error: "Invalid status"
        });
    }

    const result = await db.query(`
        UPDATE applications
        SET status = $1
        WHERE id = $2 AND user_id = $3
    `, [status, req.params.id, req.user.id]);

    if (result.rowCount === 0) {
        return res.status(404).json({
            error: "Application not found"
        });
    }

    res.json({
        message: "Status updated successfully"
    });
}));

// Edit application details
app.put("/api/applications/:id", authenticate, asyncHandler(async (req, res) => {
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

    const result = await db.query(`
        UPDATE applications
        SET company = $1, role = $2, deadline = $3, status = $4
        WHERE id = $5 AND user_id = $6
    `, [
        company.trim(),
        role.trim(),
        deadline || "",
        status,
        req.params.id,
        req.user.id
    ]);

    if (result.rowCount === 0) {
        return res.status(404).json({
            error: "Application not found"
        });
    }

    res.json({
        message: "Application updated successfully"
    });
}));

// Delete application
app.delete("/api/applications/:id", authenticate, asyncHandler(async (req, res) => {
    const result = await db.query(`
        DELETE FROM applications
        WHERE id = $1 AND user_id = $2
    `, [req.params.id, req.user.id]);

    if (result.rowCount === 0) {
        return res.status(404).json({
            error: "Application not found"
        });
    }

    res.json({
        message: "Application deleted successfully"
    });
}));

// Serve frontend
app.use(express.static(__dirname));

// Central error handler
app.use((error, req, res, next) => {
    console.error("Server error:", error.message);

    if (res.headersSent) {
        return next(error);
    }

    res.status(500).json({
        error: "Internal server error"
    });
});

// Start server
app.listen(PORT, () => {
    console.log(`ApplyTrack running at http://localhost:${PORT}`);
});
