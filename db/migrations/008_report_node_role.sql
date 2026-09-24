-- 008 - why a report names a node: an indicator it mentions, or a ransomware victim it lists.
--
-- Ransomware leak-site trackers (ransomware.live, RansomLook) name VICTIMS: `DOMAIN.COM By clop`.
-- Stored as ordinary mentions, a victim's domain showed up on its case file as "reported in" next to
-- real indicators, which reads as an accusation. The role is a column, not a word in `context`, so
-- the case file, the report page and counts can tell the two apart without parsing text.
ALTER TABLE report_nodes
    ADD COLUMN role TEXT NOT NULL DEFAULT 'mention' CHECK (role IN ('mention', 'victim'));

COMMENT ON COLUMN report_nodes.role IS
    'mention: an indicator the report names. victim: an organisation a ransomware leak-site listing names; not an IOC.';

-- Links written before this migration by the two tracker feeds were victims.
UPDATE report_nodes rn
SET role = 'victim', context = 'victim named in a ransomware leak-site listing'
FROM intel_reports r JOIN sources s ON s.id = r.source_id
WHERE rn.report_id = r.id AND s.slug IN ('ransomware-live', 'ransomlook');

-- A sighting means "this source saw this indicator"; a victim listing is not one.
DELETE FROM node_sightings ns
USING sources s
WHERE ns.source_id = s.id AND s.slug IN ('ransomware-live', 'ransomlook');
