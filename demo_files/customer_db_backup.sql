-- IronClad Demo Database Snapshot (Simulated)
-- Generated: 2026-12-01T18:00:00Z
BEGIN TRANSACTION;

CREATE TABLE customers (
    id INTEGER PRIMARY KEY,
    full_name TEXT NOT NULL,
    email TEXT NOT NULL,
    plan TEXT NOT NULL,
    balance_usd NUMERIC(10,2)
);

INSERT INTO customers VALUES (1, 'Acme Robotics', 'ops@acmerobotics.example', 'Enterprise', 24000.00);
INSERT INTO customers VALUES (2, 'Helios Labs', 'security@helioslabs.example', 'Enterprise', 18500.00);
INSERT INTO customers VALUES (3, 'Vertex Bio', 'it@vertexbio.example', 'Pro', 4200.00);

COMMIT;
