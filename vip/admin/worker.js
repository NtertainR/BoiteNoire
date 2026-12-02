// Ceci est la version original de départ //
// Créé le 1 décembre 2026 //
const ALLOWED_ORIGINS = [
    "https://laboitenoire.ca",
    "https://www.laboitenoire.ca"
];

const EVENT_SLUG = "visite-vip-2026-12-08";
const INVITATION_URL = "https://laboitenoire.ca/vip/";

function corsHeaders(origin) {
    const allowedOrigin = ALLOWED_ORIGINS.includes(origin)
        ? origin
        : ALLOWED_ORIGINS[0];

    return {
        "Access-Control-Allow-Origin": allowedOrigin,
        "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type, Authorization",
        "Vary": "Origin"
    };
}

function jsonResponse(data, status = 200, origin = "") {
    return new Response(JSON.stringify(data), {
        status,
        headers: {
            ...corsHeaders(origin),
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": "no-store"
        }
    });
}

function errorResponse(message, status, origin) {
    return jsonResponse({ success: false, error: message }, status, origin);
}

async function hashToken(token) {
    const data = new TextEncoder().encode(token);
    const hash = await crypto.subtle.digest("SHA-256", data);

    return Array.from(new Uint8Array(hash))
        .map(byte => byte.toString(16).padStart(2, "0"))
        .join("");
}

function generateToken() {
    const bytes = crypto.getRandomValues(new Uint8Array(32));

    return btoa(String.fromCharCode(...bytes))
        .replace(/\+/g, "-")
        .replace(/\//g, "_")
        .replace(/=/g, "");
}

function normalizeEmail(email) {
    return String(email || "").trim().toLowerCase();
}

function isValidEmail(email) {
    return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

async function getGuestByToken(db, token) {
    const tokenHash = await hashToken(token);

    return db.prepare(`
    SELECT
      g.id,
      g.full_name,
      g.email,
      e.id AS event_id,
      e.title,
      e.event_date,
      e.status,
      r.attendance,
      r.wants_documentation,
      r.wants_private_visit
    FROM vip_guests g
    JOIN vip_events e ON e.id = g.event_id
    LEFT JOIN vip_responses r ON r.guest_id = g.id
    WHERE g.token_hash = ?
      AND g.token_revoked = 0
      AND (
        g.token_expires_at IS NULL
        OR datetime(g.token_expires_at) > datetime('now')
      )
    LIMIT 1
  `).bind(tokenHash).first();
}

function escapeCsv(value) {
    let text = String(value ?? "");

    if (/^[=+\-@\t\r]/.test(text)) {
        text = "'" + text;
    }

    return '"' + text.replace(/"/g, '""') + '"';
}

async function handleValidate(request, env, origin) {
    let body;

    try {
        body = await request.json();
    } catch {
        return errorResponse("Requête invalide.", 400, origin);
    }

    const token = String(body.token || "");

    if (token.length < 20 || token.length > 200) {
        return errorResponse("Lien invalide ou expiré.", 401, origin);
    }

    const guest = await getGuestByToken(env.DB, token);

    if (!guest) {
        return errorResponse("Lien invalide ou expiré.", 401, origin);
    }

    if (guest.status !== "active") {
        return errorResponse("Les réponses pour cet événement sont fermées.", 403, origin);
    }

    return jsonResponse({
        success: true,
        guest: {
            name: guest.full_name || "",
            email: guest.email
        },
        event: {
            title: guest.title,
            date: guest.event_date
        },
        response: guest.attendance ? {
            attendance: guest.attendance,
            wants_documentation: Boolean(guest.wants_documentation),
            wants_private_visit: Boolean(guest.wants_private_visit)
        } : null
    }, 200, origin);
}

async function handleSubmit(request, env, origin) {
    let body;

    try {
        body = await request.json();
    } catch {
        return errorResponse("Requête invalide.", 400, origin);
    }

    const token = String(body.token || "");
    const attendance = body.attendance;

    const fullName = String(body.full_name || "").trim();

    if (fullName.length < 2 || fullName.length > 120) {
        return errorResponse("Veuillez inscrire votre nom complet.", 400, origin);
    }

    if (token.length < 20 || token.length > 200) {
        return errorResponse("Lien invalide ou expiré.", 401, origin);
    }

    if (!["yes", "no"].includes(attendance)) {
        return errorResponse("Veuillez sélectionner votre réponse.", 400, origin);
    }

    const wantsDocumentation = body.wants_documentation === true ? 1 : 0;
    const wantsPrivateVisit = body.wants_private_visit === true ? 1 : 0;

    const guest = await getGuestByToken(env.DB, token);

    if (!guest) {
        return errorResponse("Lien invalide ou expiré.", 401, origin);
    }

    if (guest.status !== "active") {
        return errorResponse("Les réponses pour cet événement sont fermées.", 403, origin);
    }

    const historyStatement = env.DB.prepare(`
    INSERT INTO vip_response_history (
      guest_id,
      attendance,
      wants_documentation,
      wants_private_visit
    )
    VALUES (?, ?, ?, ?)
  `).bind(
        guest.id,
        attendance,
        wantsDocumentation,
        wantsPrivateVisit
    );

    const responseStatement = env.DB.prepare(`
    INSERT INTO vip_responses (
      guest_id,
      attendance,
      wants_documentation,
      wants_private_visit,
      submitted_at,
      updated_at
    )
    VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
    ON CONFLICT(guest_id) DO UPDATE SET
      attendance = excluded.attendance,
      wants_documentation = excluded.wants_documentation,
      wants_private_visit = excluded.wants_private_visit,
      updated_at = CURRENT_TIMESTAMP
  `).bind(
        guest.id,
        attendance,
        wantsDocumentation,
        wantsPrivateVisit
    );

    const nameStatement = env.DB.prepare(`
  UPDATE vip_guests
  SET full_name = ?
  WHERE id = ?
`).bind(fullName, guest.id);

    await env.DB.batch([
        nameStatement,
        historyStatement,
        responseStatement
    ]);

    return jsonResponse({
        success: true,
        message: "Votre réponse a bien été enregistrée."
    }, 200, origin);
}

function isAdmin(request, env) {
    const authorization = request.headers.get("Authorization") || "";
    const suppliedKey = authorization.startsWith("Bearer ")
        ? authorization.slice(7)
        : "";

    return Boolean(
        env.ADMIN_API_KEY &&
        suppliedKey &&
        suppliedKey === env.ADMIN_API_KEY
    );
}

async function handleImport(request, env, origin) {
    let body;

    try {
        body = await request.json();
    } catch {
        return errorResponse("Fichier d'importation invalide.", 400, origin);
    }

    if (!Array.isArray(body.guests) || body.guests.length === 0) {
        return errorResponse("Aucun invité à importer.", 400, origin);
    }

    if (body.guests.length > 500) {
        return errorResponse("Maximum de 500 invités par importation.", 400, origin);
    }

    const event = await env.DB.prepare(`
    SELECT id, status
    FROM vip_events
    WHERE slug = ?
  `).bind(EVENT_SLUG).first();

    if (!event) {
        return errorResponse("Événement introuvable.", 404, origin);
    }

    if (event.status !== "active") {
        return errorResponse("L'événement est fermé.", 403, origin);
    }

    const results = [];

    for (const item of body.guests) {
        const email = normalizeEmail(item.email);
        const fullName = String(item.full_name || "").trim();

        if (!isValidEmail(email)) {
            results.push({
                email: item.email || "",
                success: false,
                error: "Adresse courriel invalide."
            });
            continue;
        }

        const token = generateToken();
        const tokenHash = await hashToken(token);

        await env.DB.prepare(`
      INSERT INTO vip_guests (
        event_id,
        full_name,
        email,
        token_hash,
        token_revoked
      )
      VALUES (?, ?, ?, ?, 0)
      ON CONFLICT(event_id, email) DO UPDATE SET
        full_name = CASE
          WHEN excluded.full_name <> '' THEN excluded.full_name
          ELSE vip_guests.full_name
        END,
        token_hash = excluded.token_hash,
        token_revoked = 0,
        token_expires_at = NULL
    `).bind(
            event.id,
            fullName,
            email,
            tokenHash
        ).run();

        results.push({
            email,
            full_name: fullName,
            success: true,
            invitation_link: INVITATION_URL + "#" + token
        });
    }

    return jsonResponse({
        success: true,
        imported: results.filter(item => item.success).length,
        rejected: results.filter(item => !item.success).length,
        guests: results
    }, 200, origin);
}

async function handleExport(env, origin) {
    const result = await env.DB.prepare(`
    SELECT
      g.full_name,
      g.email,
      CASE
        WHEN r.attendance = 'yes' THEN 'VIP Confirmé'
        WHEN r.attendance = 'no' THEN 'VIP NON-PRÉSENT'
        ELSE 'Sans réponse'
      END AS cyberimpact_group,
      r.attendance,
      r.wants_documentation,
      r.wants_private_visit,
      r.submitted_at,
      r.updated_at
    FROM vip_guests g
    JOIN vip_events e ON e.id = g.event_id
    LEFT JOIN vip_responses r ON r.guest_id = g.id
    WHERE e.slug = ?
    ORDER BY g.email
  `).bind(EVENT_SLUG).all();

    const headers = [
        "Nom",
        "Courriel",
        "Groupe Cyberimpact",
        "Présence",
        "Documentation",
        "Visite privée",
        "Première réponse",
        "Dernière modification"
    ];

    const rows = [headers.map(escapeCsv).join(",")];

    for (const guest of result.results) {
        rows.push([
            guest.full_name,
            guest.email,
            guest.cyberimpact_group,
            guest.attendance,
            guest.wants_documentation ? "Oui" : "Non",
            guest.wants_private_visit ? "Oui" : "Non",
            guest.submitted_at,
            guest.updated_at
        ].map(escapeCsv).join(","));
    }

    return new Response("\uFEFF" + rows.join("\r\n"), {
        status: 200,
        headers: {
            ...corsHeaders(origin),
            "Content-Type": "text/csv; charset=utf-8",
            "Content-Disposition": 'attachment; filename="reponses-vip.csv"',
            "Cache-Control": "no-store"
        }
    });
}

export default {
    async fetch(request, env) {
        const origin = request.headers.get("Origin") || "";
        const url = new URL(request.url);

        if (request.method === "OPTIONS") {
            return new Response(null, {
                status: 204,
                headers: corsHeaders(origin)
            });
        }

        try {
            if (url.pathname === "/health" && request.method === "GET") {
                const event = await env.DB.prepare(
                    "SELECT slug, title, event_date, status FROM vip_events WHERE slug = ?"
                ).bind(EVENT_SLUG).first();

                return jsonResponse({
                    success: true,
                    service: "boitenoire-vip-api",
                    database: Boolean(event),
                    event: event || null
                }, 200, origin);
            }

            if (url.pathname === "/api/vip/validate" && request.method === "POST") {
                return handleValidate(request, env, origin);
            }

            if (url.pathname === "/api/vip/submit" && request.method === "POST") {
                return handleSubmit(request, env, origin);
            }

            if (url.pathname.startsWith("/api/admin/")) {
                if (!isAdmin(request, env)) {
                    return errorResponse("Accès non autorisé.", 401, origin);
                }

                if (url.pathname === "/api/admin/import" && request.method === "POST") {
                    return handleImport(request, env, origin);
                }

                if (url.pathname === "/api/admin/export" && request.method === "GET") {
                    return handleExport(env, origin);
                }
            }

            return errorResponse("Route introuvable.", 404, origin);

        } catch (error) {
            console.error("Worker error:", error.message);

            return errorResponse(
                "Une erreur interne est survenue.",
                500,
                origin
            );
        }
    }
};
