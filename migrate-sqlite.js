
require("dotenv").config();

const Database = require("better-sqlite3");
const pool = require("./db");

const sqlite = new Database("applications.db", { readonly: true });

async function migrate() {
    const client = await pool.connect();

    try {
        const oldUsers = sqlite.prepare(
            "SELECT id, name, email, password FROM users"
        ).all();

        const oldApplications = sqlite.prepare(
            "SELECT id, company, role, deadline, status, user_id FROM applications"
        ).all();

        await client.query("BEGIN");

        // Track SQLite application IDs to prevent duplicate imports.
        await client.query(`
            ALTER TABLE applications
            ADD COLUMN IF NOT EXISTS source_sqlite_id INTEGER
        `);

        await client.query(`
            CREATE UNIQUE INDEX IF NOT EXISTS applications_source_sqlite_id_unique
            ON applications(source_sqlite_id)
        `);

        const userMap = new Map();

        // Match old users to existing Neon users by email.
        for (const oldUser of oldUsers) {
            let result = await client.query(
                `SELECT id FROM users
                 WHERE LOWER(email) = LOWER($1)`,
                [oldUser.email]
            );

            let newUserId;

            if (result.rows.length > 0) {
                newUserId = result.rows[0].id;
                console.log("Matched an existing Neon account.");
            } else {
                result = await client.query(
                    `INSERT INTO users (name, email, password)
                     VALUES ($1, $2, $3)
                     RETURNING id`,
                    [oldUser.name, oldUser.email, oldUser.password]
                );

                newUserId = result.rows[0].id;
                console.log("Imported an old user account.");
            }

            userMap.set(oldUser.id, newUserId);
        }

        if (userMap.size !== 1) {
            throw new Error(
                "Expected exactly one old user. Migration stopped."
            );
        }

        const defaultUserId = [...userMap.values()][0];

        let imported = 0;
        let skipped = 0;

        for (const app of oldApplications) {
            const newUserId = app.user_id == null
                ? defaultUserId
                : userMap.get(app.user_id);

            if (!newUserId) {
                throw new Error(
                    `Could not match owner of old application ${app.id}`
                );
            }

            const result = await client.query(
                `INSERT INTO applications
                 (company, role, deadline, status, user_id, source_sqlite_id)
                 VALUES ($1, $2, $3, $4, $5, $6)
                 ON CONFLICT (source_sqlite_id) DO NOTHING`,
                [
                    app.company,
                    app.role,
                    app.deadline,
                    app.status,
                    newUserId,
                    app.id
                ]
            );

            if (result.rowCount === 1) {
                imported++;
            } else {
                skipped++;
            }
        }

        await client.query("COMMIT");

        console.log("\nMigration successful!");
        console.log("Old applications:", oldApplications.length);
        console.log("Newly imported:", imported);
        console.log("Already imported:", skipped);

    } catch (error) {
        await client.query("ROLLBACK");
        console.error("Migration failed:", error.message);
    } finally {
        client.release();
        sqlite.close();
        await pool.end();
    }
}

migrate();
