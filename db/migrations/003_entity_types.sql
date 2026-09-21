-- 003 - entity identity (found while wiring the pipeline, 2026-09-20).
--
-- `entities.ent_type` was free TEXT: one threat actor could become four node types
-- (`actor`, `threat-actor`, `Threat-Actor`, `THREAT_ACTOR` - measured). The vocabulary
-- lives in banteay.indicators.types.EntityType; the database guarantees only the SHAPE
-- (lowercase snake_case, the same shape as IocType values), and an integrity check
-- (`entity_types_are_known`) guarantees membership - the pattern used for rel_type.
ALTER TABLE entities
    ADD CONSTRAINT ent_type_shape CHECK (ent_type ~ '^[a-z][a-z0-9]*(_[a-z0-9]+)*$');

-- nodes.node_type is the same string (entities.ent_type == nodes.node_type is an
-- integrity check); give it the same shape guarantee.
ALTER TABLE nodes
    ADD CONSTRAINT node_type_shape CHECK (node_type ~ '^[a-z][a-z0-9]*(_[a-z0-9]+)*$');
